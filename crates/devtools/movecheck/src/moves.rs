//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Move-only verification over two file sets.
//!
//! [`verify_files`] compares base and head contents file by file. The item
//! key is (kind, name, envelope chain, canonical tokens); the multiset of
//! keys must be equal on both sides except for the closed allowlist of
//! [`AllowedKind`]. Every other difference is a typed [`Violation`], and
//! anything unmodeled refuses with [`MoveError::Unsupported`].
//!
//! Positions correspond in only three ways: the same file with the same
//! envelope chain; a split child with the same chain (tied to its root by
//! the `split-from` header); or a tests-out extraction (the base chain
//! minus the extracted inline module, in the file the declaration names).
//! A move between pre-existing modules, or into a file that is not a new
//! split child, never corresponds.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::MoveError;
use crate::collect::{
    Container, EnvelopeFrame, ItemKind, ModDecl, NormItem, VisDetail, chain_key, collect_file,
    show_chain,
};
use crate::resolve::{ModuleGraph, ModulePathProof};

/// Schema id of the JSON report.
pub const SCHEMA: &str = "p11scope-movecheck/1";

/// One input file: its repo-relative path and full content.
#[derive(Debug, Clone)]
pub struct FileContent {
    /// Repo-relative path with `/` separators.
    pub rel: String,
    /// Full file content.
    pub text: String,
}

/// Options for [`verify_files`].
#[derive(Debug, Clone, Default)]
pub struct VerifyOptions {
    /// Base revision name for the report.
    pub base_rev: String,
    /// Head revision name for the report.
    pub head_rev: String,
    /// The base side's module graph (roots, ownership, edges).
    pub base_graph: ModuleGraph,
    /// The head side's module graph (roots, ownership, edges).
    pub head_graph: ModuleGraph,
    /// Additional head-side files collected for scope proofs only:
    /// never matched, counted or reported (fixture scaffolding; real
    /// runs leave this empty and void scope proofs over uncollected
    /// holders instead).
    pub scope_files: Vec<FileContent>,
}

/// A file of the compared set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangedFile {
    /// Repo-relative path.
    pub path: String,
    /// `added`, `modified` or `deleted`.
    pub status: String,
}

/// A matched item whose file differs between the sides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MovedItem {
    /// Item kind word.
    pub kind: String,
    /// Item name.
    pub name: String,
    /// Base file.
    pub from: String,
    /// Head file.
    pub to: String,
}

/// One allowed difference with its site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowedEntry {
    /// Allowed-difference kind.
    pub kind: AllowedKind,
    /// `kind name @ file:line` site.
    pub site: String,
    /// Detail (transition, target, names).
    pub detail: String,
}

/// The closed allowlist. Each variant names one row of the contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AllowedKind {
    /// A new `mod <c>;` line in R4 form naming a new split child.
    RecipeModule,
    /// An inline `mod name { … }` extracted to a file with the same
    /// attributes and visibility.
    TestsOut,
    /// The two SPDX lines plus the `split-from` line of a new file.
    NewFileHeader,
    /// `use super::*;` in a child, or `<vis> use self::<child>::*;` in
    /// a root for a child created in this commit.
    Facade,
    /// `use super::{…};` or `use self::<child>::<Name>;` in a root.
    RootHelperImport,
    /// An R7 visibility re-expression on a moved item.
    Visibility,
    /// A new empty `impl` / `extern` / `trait` header equal to a base
    /// header of the same file set.
    NewImplHeader,
}

/// A test that gained one path segment by moving into a topic child.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenamedTest {
    /// Head file holding the test.
    pub file: String,
    /// The added module segment (the child stem).
    pub added_segment: String,
    /// Test name.
    pub name: String,
}

/// One violation with its site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Violation {
    /// Violation kind.
    pub kind: ViolationKind,
    /// `kind name @ file:line` site (pairs use `base -> head`).
    pub site: String,
    /// Detail (chains, transitions, expected forms).
    pub detail: String,
}

/// The typed violations. Everything outside the closed allowlist is one
/// of these.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ViolationKind {
    /// Same kind and name on both sides but different tokens.
    ChangedTokens,
    /// An item found only on the base side.
    Missing,
    /// An item found only on the head side.
    Added,
    /// Same kind, name and tokens but a non-corresponding envelope chain.
    EnvelopeChanged,
    /// A new, removed or edited `use` outside the facade and helper
    /// forms, or a non-facade `use` in a child.
    UseChanged,
    /// A changed, added or removed module structure outside the recipe
    /// and tests-out forms.
    ModChanged,
    /// A `macro_rules!` definition changed files outside a tests-out
    /// extraction.
    MacroMoved,
    /// An R12-pinned item changed files.
    PinnedMoved,
    /// A visibility change outside the R7 forms, or two `pub(in …)`
    /// paths for one root.
    VisibilityWidened,
    /// A new file with a missing or wrong header, a wrong root, or a
    /// position outside its root's child directory.
    HeaderInvalid,
    /// A new declaration in the wrong R4 form.
    WrongDeclForm,
    /// A removed or added non-doc comment.
    CommentLost,
}

/// The result of comparing one split.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveReport {
    /// Report schema id.
    pub schema: String,
    /// Base revision name.
    pub base: String,
    /// Head revision name.
    pub head: String,
    /// Compared files with their statuses, sorted by path.
    pub files: Vec<ChangedFile>,
    /// Collected items on the base side.
    pub items_base: usize,
    /// Collected items on the head side (new-file headers excluded).
    pub items_head: usize,
    /// Matched items whose file differs between the sides.
    pub moved: Vec<MovedItem>,
    /// Every allowed difference with its site.
    pub allowed: Vec<AllowedEntry>,
    /// Tests that gained one path segment.
    pub renamed_tests: Vec<RenamedTest>,
    /// The single `pub(in …)` path per root that widened into one.
    pub pub_in_paths: BTreeMap<String, String>,
    /// Every violation with its site.
    pub violations: Vec<Violation>,
    /// True when no violation was found.
    pub move_only: bool,
}

/// Compare base and head file sets.
///
/// `base` holds (path, content) at the base revision, `head` at the head
/// revision; a path present in only one set is deleted or added. An empty
/// pair of sets is a [`MoveError::Usage`] error, so a wrong revision
/// cannot silently verify nothing.
pub fn verify_files(
    base: &[FileContent],
    head: &[FileContent],
    opts: &VerifyOptions,
) -> Result<MoveReport, MoveError> {
    let (report, _) = verify_inner(base, head, opts)?;
    Ok(report)
}

/// An item-to-file mapping row for ports: the base item and the head file
/// holding it, or `None` when it has no head twin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhereRow {
    /// Item kind word.
    pub kind: String,
    /// Item name.
    pub name: String,
    /// Rendered envelope chain.
    pub chain: String,
    /// Base line.
    pub line: usize,
    /// Head file holding the item, or `None`.
    pub head: Option<String>,
    /// Head line, when held.
    pub head_line: Option<usize>,
}

/// Map each item of base file `rel` to the head file holding it.
pub fn where_moved(
    rel: &str,
    base: &[FileContent],
    head: &[FileContent],
    opts: &VerifyOptions,
) -> Result<Vec<WhereRow>, MoveError> {
    let (_, matches) = verify_inner(base, head, opts)?;
    let mut rows = Vec::new();
    for found in matches.into_iter().filter(|found| found.base_file == rel) {
        rows.push(WhereRow {
            kind: found.kind,
            name: found.name,
            chain: found.chain,
            line: found.base_line,
            head: found.head_file,
            head_line: found.head_line,
        });
    }
    rows.sort_by_key(|row| row.line);
    Ok(rows)
}

/// One base item with its head twin, if any.
struct FoundItem {
    kind: String,
    name: String,
    chain: String,
    base_file: String,
    base_line: usize,
    head_file: Option<String>,
    head_line: Option<usize>,
}

/// Compare and also return the base-to-head item mapping.
fn verify_inner(
    base: &[FileContent],
    head: &[FileContent],
    opts: &VerifyOptions,
) -> Result<(MoveReport, Vec<FoundItem>), MoveError> {
    if base.is_empty() && head.is_empty() {
        return Err(MoveError::Usage(
            "movecheck: no .rs files differ between the revisions".to_owned(),
        ));
    }
    let mut base_files: Vec<Collected> = Vec::new();
    for file in base {
        base_files.push(Collected::collect(&file.rel, &file.text)?);
    }
    let mut head_files: Vec<Collected> = Vec::new();
    for file in head {
        head_files.push(Collected::collect(&file.rel, &file.text)?);
    }
    let base_rels: HashSet<&str> = base_files.iter().map(|file| file.rel.as_str()).collect();
    let head_rels: HashSet<&str> = head_files.iter().map(|file| file.rel.as_str()).collect();
    let mut state = State::new(opts, &base_files, &head_files, base);
    // Headers first: they tie children to roots for everything below.
    for file in head_files
        .iter()
        .filter(|file| !base_rels.contains(file.rel.as_str()))
    {
        let text = head
            .iter()
            .find(|held| held.rel == file.rel)
            .map(|held| held.text.as_str())
            .unwrap_or("");
        state.validate_new_file(file, text, base);
    }
    // Token-level fail-closed scans over every compared file: unmodeled
    // loader and macro-definition shapes refuse before any matching
    // trusts the multisets. The macro scan subsumes item-level detection
    // (it also sees function bodies and macro token streams).
    scan_compared_files(base, head)?;
    check_head_unused_subst(opts)?;
    // File-level inner attributes pin byte-exact: they belong to no
    // item, so no item comparison sees them.
    check_inner_attrs(&base_files, &head_files)?;
    // Declarations in head roots: recipe, tests-out, or a violation.
    state.validate_decls(&base_files, &head_files)?;
    // A `use super::*;` line already present in a recipe split root
    // makes the child's facade-shaped line provenance-unprovable (it
    // may be moved, not new). Runs after declarations so tests-out-only
    // roots stay exempt: their children have no facade and preserve
    // the module path, so a moved glob is unaffected there.
    check_recipe_root_globs(base, head, &state.children, &state.recipe_pairs)?;
    // Every child must be named by its root.
    state.check_children_named();
    let report = state.finish(&base_files, &head_files, &base_rels, &head_rels)?;
    let mut found = Vec::new();
    for (index, item) in state.base_items.iter().enumerate() {
        let twin = state.base_twin[index].map(|head_index| &state.head_items[head_index]);
        found.push(FoundItem {
            kind: item.kind.word().to_owned(),
            name: item.name.clone(),
            chain: show_chain(&item.chain),
            base_file: item.file.clone(),
            base_line: item.line,
            head_file: twin.map(|held| held.file.clone()),
            head_line: twin.map(|held| held.line),
        });
    }
    Ok((report, found))
}

/// One collected side file.
struct Collected {
    rel: String,
    items: Vec<NormItem>,
    comments: Vec<crate::collect::Comment>,
    mod_decls: Vec<ModDecl>,
    inner_attrs: Vec<(usize, String)>,
}

impl Collected {
    fn collect(rel: &str, text: &str) -> Result<Collected, MoveError> {
        let collected = collect_file(rel, text)?;
        Ok(Collected {
            rel: rel.to_owned(),
            items: collected.items,
            comments: collected.comments,
            mod_decls: collected.mod_decls,
            inner_attrs: collected.inner_attrs,
        })
    }
}

/// Refuse when a file present on both sides changed its file-level
/// inner attributes: module docs and `#![…]` settings belong to no
/// item, so no item comparison sees them. The lists pin byte-exact
/// (canonically: literals byte-for-byte, order significant); the
/// refusal names the first differing attribute's line.
fn check_inner_attrs(base_files: &[Collected], head_files: &[Collected]) -> Result<(), MoveError> {
    for base in base_files {
        let Some(head) = head_files.iter().find(|held| held.rel == base.rel) else {
            continue;
        };
        if base.inner_attrs == head.inner_attrs {
            continue;
        }
        let line = first_inner_diff(&base.inner_attrs, &head.inner_attrs);
        return Err(MoveError::Unsupported {
            file: base.rel.clone(),
            line,
            kind: "file-level inner attributes changed (module docs and inner attrs are pinned byte-exact)"
                .to_owned(),
        });
    }
    Ok(())
}

/// The line of the first differing inner attribute: the base side's
/// line when the base list covers the position, else the head side's.
fn first_inner_diff(base: &[(usize, String)], head: &[(usize, String)]) -> usize {
    let shared = base.len().min(head.len());
    for index in 0..shared {
        if base[index].1 != head[index].1 {
            return base[index].0;
        }
    }
    if base.len() > head.len() {
        return base.get(shared).map(|(line, _)| *line).unwrap_or(1);
    }
    head.get(shared).map(|(line, _)| *line).unwrap_or(1)
}

/// How a matched pair corresponds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MatchKind {
    /// Same file, same envelope chain.
    Same,
    /// Split child, same chain.
    Recipe,
    /// Tests-out extraction: base chain minus the extracted module.
    TestsOut,
}

/// The matching state: flattened items, correspondence tables, and the
/// growing report rows.
struct State<'o> {
    opts: &'o VerifyOptions,
    base_items: Vec<NormItem>,
    head_items: Vec<NormItem>,
    base_matched: Vec<bool>,
    head_matched: Vec<bool>,
    base_consumed: Vec<bool>,
    head_consumed: Vec<bool>,
    base_twin: Vec<Option<usize>>,
    head_twin: Vec<Option<usize>>,
    match_kind: Vec<MatchKind>,
    /// Child rel -> root rel, from `split-from` headers.
    children: HashMap<String, String>,
    /// New-file rels (head-only).
    new_files: HashSet<String>,
    /// Compared head rels: parent-module scopes below prove only
    /// over collected files, so uncollected holders void the proof.
    head_rels: HashSet<String>,
    /// Scope-only head items (fixture scaffolding): visible to scope
    /// proofs, invisible to matching, counts and reports.
    scope_items: Vec<NormItem>,
    /// Scope-only head rels (see `scope_items`).
    scope_rels: HashSet<String>,
    /// Child rels holding a facade line (at most one each).
    facade_child: HashSet<String>,
    /// (root, child) facade re-exports (at most one each).
    facade_root: HashSet<(String, String)>,
    /// (root, child) pairs with any glob-shaped line, allowed or not,
    /// with the use's enclosing chain and visibility for the nested
    /// allowlist.
    facade_seen: HashMap<(String, String), (Vec<EnvelopeFrame>, VisDetail)>,
    /// Roots holding a `use super::{…}` helper (at most one each).
    helper_super: HashSet<String>,
    /// (root, child, name) named helpers (at most one each), with the
    /// use's enclosing chain and visibility for the nested allowlist.
    helper_named: HashMap<(String, String, String), (Vec<EnvelopeFrame>, VisDetail)>,
    /// (root, child) recipe pairs.
    recipe_pairs: HashSet<(String, String)>,
    /// Nested recipe pairs with the declaration chain canons (outermost
    /// first): a subset of [`State::recipe_pairs`] whose base chains
    /// strip the chain to the head chain.
    nested_chains: HashMap<(String, String), Vec<String>>,
    /// (root, child) tests-out pairs with the extracted envelope canon.
    testsout_pairs: HashMap<(String, String), String>,
    /// (root, child) pairs named by a head declaration.
    named_children: HashSet<(String, String)>,
    allowed: Vec<AllowedEntry>,
    violations: Vec<Violation>,
    /// Root -> `pub(in …)` paths introduced by widenings.
    pub_in: HashMap<String, HashSet<String>>,
    /// Base file texts by rel, for rustfmt normalisation spans.
    base_texts: HashMap<String, String>,
    /// Normalised canons by (base item, head chain depth).
    fmt_cache: HashMap<(usize, usize), Option<String>>,
    /// Head-side `#[path]`-loaded files (unconditional and
    /// conditional): decides the required declaration form.
    head_loaded: HashSet<String>,
    /// Base-side `#[path]`-loaded files: the base visibility
    /// denotation is proven from the base loader graph, so a base
    /// file reached through `#[path]` cannot prove a parent either.
    base_loaded: HashSet<String>,
}

impl<'o> State<'o> {
    fn new(
        opts: &'o VerifyOptions,
        base_files: &[Collected],
        head_files: &[Collected],
        base: &[FileContent],
    ) -> State<'o> {
        let mut base_items = Vec::new();
        for file in base_files {
            base_items.extend(file.items.iter().cloned());
        }
        let mut base_texts = HashMap::new();
        for file in base {
            base_texts.insert(file.rel.clone(), file.text.clone());
        }
        // Scaffolding parses with the graph inputs already, so a
        // scope file that fails here is skipped (its holder then
        // voids scope proofs instead of poisoning them).
        let mut scope_items = Vec::new();
        for file in &opts.scope_files {
            if let Ok(collected) = Collected::collect(&file.rel, &file.text) {
                scope_items.extend(collected.items);
            }
        }
        let scope_rels: HashSet<String> = opts
            .scope_files
            .iter()
            .map(|file| file.rel.clone())
            .collect();
        let mut head_items = Vec::new();
        for file in head_files {
            head_items.extend(file.items.iter().cloned());
        }
        let base_len = base_items.len();
        let head_len = head_items.len();
        let (plain, conditional) = opts.head_graph.path_loads();
        let mut head_loaded = plain;
        head_loaded.extend(conditional);
        let (base_plain, base_conditional) = opts.base_graph.path_loads();
        let mut base_loaded = base_plain;
        base_loaded.extend(base_conditional);
        State {
            opts,
            head_loaded,
            base_loaded,
            base_items,
            head_items,
            base_matched: vec![false; base_len],
            head_matched: vec![false; head_len],
            base_consumed: vec![false; base_len],
            head_consumed: vec![false; head_len],
            base_twin: vec![None; base_len],
            head_twin: vec![None; head_len],
            match_kind: vec![MatchKind::Same; head_len],
            children: HashMap::new(),
            new_files: HashSet::new(),
            head_rels: head_files.iter().map(|file| file.rel.clone()).collect(),
            scope_items,
            scope_rels,
            facade_child: HashSet::new(),
            facade_root: HashSet::new(),
            facade_seen: HashMap::new(),
            helper_super: HashSet::new(),
            helper_named: HashMap::new(),
            recipe_pairs: HashSet::new(),
            nested_chains: HashMap::new(),
            testsout_pairs: HashMap::new(),
            named_children: HashSet::new(),
            allowed: Vec::new(),
            violations: Vec::new(),
            pub_in: HashMap::new(),
            base_texts,
            fmt_cache: HashMap::new(),
        }
    }

    fn allow(&mut self, kind: AllowedKind, site: String, detail: String) {
        self.allowed.push(AllowedEntry { kind, site, detail });
    }

    fn violate(&mut self, kind: ViolationKind, site: String, detail: String) {
        self.violations.push(Violation { kind, site, detail });
    }

    /// Validate a head-only file's header and tie it to its root.
    ///
    /// The header is the two SPDX lines in the root's exact form plus
    /// `//! split-from: <root>` on line 3, and the file must sit in its
    /// root's child directory.
    fn validate_new_file(&mut self, file: &Collected, text: &str, base: &[FileContent]) {
        self.new_files.insert(file.rel.clone());
        // New-file inner attributes compare through the header check, not
        // as a generic entry.
        for (index, item) in self.head_items.iter().enumerate() {
            if item.file == file.rel && item.kind == ItemKind::Inner {
                self.head_consumed[index] = true;
            }
        }
        let mut problems: Vec<String> = Vec::new();
        let lines: Vec<&str> = text.lines().collect();
        let root = lines
            .get(2)
            .and_then(|line| line.strip_prefix("//! split-from: "))
            .filter(|root| !root.is_empty())
            .map(str::to_owned);
        let Some(root) = root else {
            problems.push("line 3 is not `//! split-from: <root>`".to_owned());
            self.emit_header_problems(&file.rel, &problems);
            return;
        };
        let Some(root_text) = base
            .iter()
            .find(|held| held.rel == root)
            .map(|held| held.text.as_str())
        else {
            problems.push(format!("split-from names {root}, not a base file"));
            self.emit_header_problems(&file.rel, &problems);
            return;
        };
        self.children.insert(file.rel.clone(), root.clone());
        let root_lines: Vec<&str> = root_text.lines().collect();
        let spdx_ok = lines.len() >= 2
            && root_lines.len() >= 2
            && lines[0] == root_lines[0]
            && lines[1] == root_lines[1]
            && is_spdx_id_line(lines[0])
            && is_spdx_copy_line(lines[1]);
        if !spdx_ok {
            problems.push("first two lines are not the root's SPDX pair".to_owned());
        }
        if !inner_matches_header(file, lines[0], lines[1], &root) {
            problems.push(
                "inner attributes are not exactly the header lines plus split-from".to_owned(),
            );
        }
        let expected_dir = r3_child_dir(&root);
        if !child_dir_ok(&expected_dir, &file.rel) {
            problems.push(format!(
                "child outside its root's flat directory {expected_dir}"
            ));
        }
        if problems.is_empty() {
            self.allow(
                AllowedKind::NewFileHeader,
                file.rel.clone(),
                format!("split-from: {root}"),
            );
        } else {
            self.emit_header_problems(&file.rel, &problems);
        }
    }

    fn emit_header_problems(&mut self, rel: &str, problems: &[String]) {
        for problem in problems {
            self.violate(
                ViolationKind::HeaderInvalid,
                rel.to_owned(),
                problem.clone(),
            );
        }
    }

    /// Validate every declaration of every head root: recipe declarations,
    /// tests-out extractions, or a violation. Validated declarations (and
    /// extracted inline twins) are consumed so the generic matcher skips
    /// them.
    fn validate_decls(
        &mut self,
        base_files: &[Collected],
        head_files: &[Collected],
    ) -> Result<(), MoveError> {
        let base_rels: HashSet<&str> = base_files.iter().map(|file| file.rel.as_str()).collect();
        let mut seen: HashSet<(String, String, String)> = HashSet::new();
        for file in head_files {
            if !base_rels.contains(file.rel.as_str()) {
                continue;
            }
            let decls = file.mod_decls.clone();
            for decl in &decls {
                // A plain declaration inside an inline module resolves by
                // the unmodeled module-directory rule: it compares through
                // the generic matcher (a new one is `ModChanged`), never
                // here. A nested `#[path]` declaration resolves against
                // its nested base and validates below.
                if !decl.chain.is_empty() && decl.path_values.is_empty() {
                    continue;
                }
                self.validate_decl(&file.rel, decl, base_files, head_files, &mut seen)?;
            }
        }
        Ok(())
    }

    fn validate_decl(
        &mut self,
        root: &str,
        decl: &ModDecl,
        base_files: &[Collected],
        head_files: &[Collected],
        seen: &mut HashSet<(String, String, String)>,
    ) -> Result<(), MoveError> {
        // An unchanged declaration compares through the generic matcher.
        if base_has_decl(base_files, root, decl) {
            return Ok(());
        }
        // A second new declaration of one name in one scope never
        // compiles (E0259); the same name in another inline module is a
        // separate scope.
        if !seen.insert((root.to_owned(), chain_key(&decl.chain), decl.name.clone())) {
            self.violate(
                ViolationKind::ModChanged,
                format!("mod {} @ {root}:{}", decl.name, decl.line),
                "duplicate declaration".to_owned(),
            );
            let _ = self.consume_head_decl(root, &decl.name, &decl.chain);
            return Ok(());
        }
        // Pairing policy (recipe R3, verbatim the old pairing): a
        // top-level plain declaration names its stem-dir candidate in
        // a non-loaded root and its file-dir candidate in a `mod.rs`
        // or `#[path]`-loaded root. The tie plus the stem identify the
        // intended child; a resolution mismatch against that pairing
        // is a FORM issue, never a lone declaration. The resolver owns
        // rustc truth (ownership, joins, refusals); pairing owns
        // authorial intent. (`#[path]` declarations pair by their
        // resolved target: the value IS the intent.) A plain
        // declaration grants only where the pairing target coincides
        // with rustc's own resolution — plain roots require `#[path]`,
        // so they never grant plain — and any divergence lands in
        // the form arms below, never in a grant.
        let resolved: ResolvedDecl = if decl.path_values.is_empty() {
            // The pairing target stands alone (a top-level `#[path]`
            // would join onto the file's directory, as before). But
            // `is_path` comes from the graph edge, not the empty
            // direct values: a `cfg_attr`-carried `path` names a
            // conditional target the tests-out guard must refuse.
            // The display base comes from the edge too when the graph
            // resolved the declaration.
            let edge = self.opts.head_graph.edge(root, decl.line, &decl.name);
            let edge_is_path = edge.is_some_and(|found| found.is_path);
            let base = edge
                .map(|found| found.base.clone())
                .unwrap_or_else(|| dirname(root));
            ResolvedDecl {
                targets: vec![(pair_plain_target(root, &decl.name, &self.head_loaded), true)],
                base,
                is_path: edge_is_path,
            }
        } else {
            // An unresolvable declaration (unreached file, ambiguous
            // candidates, tainted directory) compares through the
            // generic matcher: dead code never resolves, and reached
            // files refuse those shapes when the graph builds.
            let Some(found) = decl_targets(root, decl, &self.opts.head_graph) else {
                return Ok(());
            };
            found
        };
        // The validated target: the tied child when one candidate
        // names it (conditional declarations may carry several),
        // else the first candidate.
        let (target, loadable) = pick_decl_target(&resolved.targets, &self.children, root);
        let head_rels: HashSet<&str> = head_files.iter().map(|file| file.rel.as_str()).collect();
        // An unloadable target reports exactly like a missing one:
        // rustc opens neither.
        if !loadable || !head_rels.contains(target.as_str()) || !self.new_files.contains(&target) {
            // Intended-child miss: the root ties a child of this stem, but
            // the declaration resolves elsewhere (the plain-`mod`-in-a-
            // `#[path]`-loaded-root trap, or a mistyped `#[path]`). That is
            // the wrong form, not a lone declaration.
            if let Some(intended) = intended_child(&self.children, root, &decl.name) {
                self.violate(
                    ViolationKind::WrongDeclForm,
                    format!("mod {} @ {root}:{}", decl.name, decl.line),
                    miss_detail(&target, loadable, &intended),
                );
                // Naming the intended child satisfies the tie even when
                // the load fails: the declaration MEANS this child (same
                // target it ties), so the load failure is the FORM
                // violation, not a missing declaration. A miss onto a
                // different target breaks the tie as before.
                if !loadable && target == intended && self.new_files.contains(&target) {
                    self.named_children
                        .insert((root.to_owned(), intended.clone()));
                }
                let _ = self.consume_head_decl(root, &decl.name, &decl.chain);
                return Ok(());
            }
            // A new declaration that names no new child (lone, or naming
            // an existing file) falls through to the generic matcher,
            // which reports it as `ModChanged`.
            return Ok(());
        }
        let tied_to_root = self.children.get(&target).is_some_and(|held| held == root);
        if !tied_to_root {
            self.violate(
                ViolationKind::ModChanged,
                format!("mod {} @ {root}:{}", decl.name, decl.line),
                format!("declaration names {target}, not a child of this root"),
            );
            let _ = self.consume_head_decl(root, &decl.name, &decl.chain);
            return Ok(());
        }
        if !self
            .named_children
            .insert((root.to_owned(), target.clone()))
        {
            self.violate(
                ViolationKind::ModChanged,
                format!("mod {} @ {root}:{}", decl.name, decl.line),
                format!("duplicate declaration of {target}"),
            );
            let _ = self.consume_head_decl(root, &decl.name, &decl.chain);
            return Ok(());
        }
        // A nested `#[path]` declaration always takes the recipe shape:
        // the inline module stays and the child descends one module
        // level. Extracting a nested inline module (tests-out at depth)
        // is not modeled and falls out as non-corresponding.
        if !decl.chain.is_empty() {
            self.validate_recipe_decl(root, decl, &target, &resolved.base);
            return Ok(());
        }
        // Tests-out shape: the base root holds an inline module of this
        // name. The declaration's `#[path]` (if any) is invisible to the
        // envelope comparison: the inline form cannot carry one.
        if let Some(inline) = base_inline_envelope(base_files, root, &decl.name) {
            if inline == decl.envelope_bare {
                self.validate_testsout_form(root, decl, &target, &resolved)?;
            } else {
                self.violate(
                    ViolationKind::ModChanged,
                    format!("mod {} @ {root}:{}", decl.name, decl.line),
                    "extracted declaration envelope differs from the inline module".to_owned(),
                );
                let _ = self.consume_head_decl(root, &decl.name, &decl.chain);
            }
            return Ok(());
        }
        self.validate_recipe_decl(root, decl, &target, &resolved.base);
        Ok(())
    }

    /// Check a validated declaration's R4 form against the head
    /// module graph: `#[path]` exactly when the declaration is nested
    /// or the root is a test root, `#[path]`-loaded, or a plain crate
    /// root (its plain declarations resolve beside itself, so only a
    /// `#[path]` value can bridge the policy child directory).
    /// Recipe splits and tests-out extractions share this rule with
    /// no carve-out: a plain declaration in a plain crate root loads
    /// beside the root, never the child, so granting it would prove
    /// a tree rustc rejects. The resolved target must equal the exact
    /// flat child path. The displayed `#[path]` value is relative to
    /// the declaration's joined base, so a nested declaration expects
    /// a `..`-rewritten value. Returns the expected form and whether
    /// it holds.
    fn decl_form(&self, root: &str, decl: &ModDecl, target: &str, base: &str) -> (String, bool) {
        let prefix = if base.is_empty() {
            String::new()
        } else {
            format!("{base}/")
        };
        let relative = target.strip_prefix(prefix.as_str()).unwrap_or(target);
        let graph = &self.opts.head_graph;
        let mut needs_path = !decl.chain.is_empty()
            || graph.test_roots.contains(root)
            || self.head_loaded.contains(root);
        if !is_mod_rs(root) && graph.roots.contains(root) {
            // A plain crate root resolves its plain declarations
            // beside itself, so naming the policy child takes a path.
            needs_path = true;
        }
        let expected = if needs_path {
            format!("#[path = \"{relative}\"] mod {};", decl.name)
        } else {
            format!("mod {};", decl.name)
        };
        let expected_child = format!("{}{}.rs", r3_child_dir(root), decl.name);
        if target != expected_child {
            return (
                format!("expected {expected} resolving to {expected_child}, got {target}"),
                false,
            );
        }
        let form_ok = if needs_path {
            decl.path_values.len() == 1
        } else {
            decl.path_values.is_empty()
        };
        (expected, form_ok)
    }

    /// Form check for a tests-out declaration: `#[path]` exactly when
    /// the root is a test root, `#[path]`-loaded, or a plain crate
    /// root (extractions bridge the policy child directory exactly
    /// like recipe splits). The attributes and visibility already
    /// match by envelope equality.
    /// Conditional targets refuse: the extraction file is one file,
    /// but the declaration names it only under an unproven cfg.
    fn validate_testsout_form(
        &mut self,
        root: &str,
        decl: &ModDecl,
        target: &str,
        resolved: &ResolvedDecl,
    ) -> Result<(), MoveError> {
        let site = format!("mod {} @ {root}:{}", decl.name, decl.line);
        if resolved.targets.len() != 1 || (resolved.is_path && decl.path_values.is_empty()) {
            return Err(refusal(
                root,
                decl.line,
                "conditional `#[path]` targets for an extraction (active target unprovable)",
            ));
        }
        let (expected, form) = self.decl_form(root, decl, target, &resolved.base);
        if !form {
            self.violate(
                ViolationKind::WrongDeclForm,
                site,
                format!("expected {expected}"),
            );
            let _ = self.consume_head_decl(root, &decl.name, &decl.chain);
            return Ok(());
        }
        let twin = self.consume_head_decl(root, &decl.name, &decl.chain);
        let Some(twin) = twin else {
            // Cannot happen: every declaration record has its item. Fail
            // closed without recording a pair the matcher would trust.
            return Ok(());
        };
        self.testsout_pairs.insert(
            (root.to_owned(), target.to_owned()),
            decl.envelope_bare.clone(),
        );
        self.allow(
            AllowedKind::TestsOut,
            site,
            format!("extracted to {target}"),
        );
        self.consume_base_inline(root, &decl.name, twin);
        Ok(())
    }

    /// Checks for a recipe declaration: private, no attribute except an
    /// R4 `#[path]`, and the R4 form for its root. Nested declarations
    /// additionally record their chain, which correspondence strips.
    fn validate_recipe_decl(&mut self, root: &str, decl: &ModDecl, target: &str, base: &str) {
        let site = format!("mod {} @ {root}:{}", decl.name, decl.line);
        if !decl.vis_private {
            self.violate(
                ViolationKind::ModChanged,
                site,
                "recipe declaration is not private".to_owned(),
            );
            let _ = self.consume_head_decl(root, &decl.name, &decl.chain);
            return;
        }
        if decl.has_other_attrs {
            self.violate(
                ViolationKind::ModChanged,
                site,
                "recipe declaration carries an attribute other than #[path]".to_owned(),
            );
            let _ = self.consume_head_decl(root, &decl.name, &decl.chain);
            return;
        }
        let (expected, form) = self.decl_form(root, decl, target, base);
        if form {
            self.recipe_pairs
                .insert((root.to_owned(), target.to_owned()));
            if !decl.chain.is_empty() {
                self.nested_chains.insert(
                    (root.to_owned(), target.to_owned()),
                    decl.chain.iter().map(|frame| frame.canon.clone()).collect(),
                );
            }
            self.allow(
                AllowedKind::RecipeModule,
                site,
                format!("new child {target}"),
            );
        } else {
            self.violate(
                ViolationKind::WrongDeclForm,
                site,
                format!("expected {expected}"),
            );
        }
        let _ = self.consume_head_decl(root, &decl.name, &decl.chain);
    }

    /// Every tied child must be named by its root's declarations.
    fn check_children_named(&mut self) {
        let mut orphans: Vec<(String, String)> = self
            .children
            .iter()
            .filter(|(child, root)| {
                !self
                    .named_children
                    .contains(&(root.to_string(), child.to_string()))
            })
            .map(|(child, root)| (child.clone(), root.clone()))
            .collect();
        orphans.sort();
        for (child, root) in orphans {
            self.violate(
                ViolationKind::ModChanged,
                child.clone(),
                format!("child is not declared by its root {root}"),
            );
        }
    }

    /// Consume the head declaration item for (`root`, `name`) at the
    /// declaration's chain, returning its index when present.
    fn consume_head_decl(
        &mut self,
        root: &str,
        name: &str,
        chain: &[EnvelopeFrame],
    ) -> Option<usize> {
        for (index, item) in self.head_items.iter().enumerate() {
            if !self.head_consumed[index]
                && item.file == root
                && item.kind == ItemKind::Mod
                && item.name == name
                && chain_key(&item.chain) == chain_key(chain)
            {
                self.head_consumed[index] = true;
                return Some(index);
            }
        }
        None
    }

    /// Consume the root-level base inline twin and record the tests-out
    /// mapping to the already-consumed head declaration `twin`.
    fn consume_base_inline(&mut self, root: &str, name: &str, twin: usize) {
        for (index, item) in self.base_items.iter().enumerate() {
            if !self.base_consumed[index]
                && item.file == root
                && item.kind == ItemKind::Mod
                && item.name == name
                && item.chain.is_empty()
            {
                self.base_consumed[index] = true;
                self.base_matched[index] = true;
                self.base_twin[index] = Some(twin);
                self.head_matched[twin] = true;
                self.head_twin[twin] = Some(index);
                self.match_kind[twin] = MatchKind::TestsOut;
                return;
            }
        }
    }

    /// True when the two positions correspond: the same file with the same
    /// envelope chain, a recipe child with the same chain, a nested recipe
    /// child with the base chain minus the declaration chain, or a
    /// tests-out extraction (the base chain minus the extracted module,
    /// whose envelope equals the declaration's).
    fn corresponds(&self, base_item: &NormItem, head_item: &NormItem) -> Option<MatchKind> {
        let base_chain = chain_key(&base_item.chain);
        let head_chain = chain_key(&head_item.chain);
        if base_item.file == head_item.file && base_chain == head_chain {
            return Some(MatchKind::Same);
        }
        let pair = (base_item.file.clone(), head_item.file.clone());
        if self.recipe_pairs.contains(&pair) && base_chain == head_chain {
            return Some(MatchKind::Recipe);
        }
        if let Some(canons) = self.nested_chains.get(&pair)
            && chain_strips_to(&base_item.chain, canons, &head_item.chain)
        {
            return Some(MatchKind::Recipe);
        }
        if let Some(extracted) = self.testsout_pairs.get(&pair)
            && head_item.chain.len() + 1 == base_item.chain.len()
            && base_item.chain.first().is_some_and(|frame| {
                frame.container == crate::collect::Container::Mod && &frame.canon == extracted
            })
            && chain_key(&base_item.chain[1..]) == head_chain
        {
            return Some(MatchKind::TestsOut);
        }
        None
    }

    /// True when the pair may match exactly: macro definitions correspond
    /// only within a file or through a tests-out extraction, and pinned
    /// items only within a file.
    fn may_match(&self, base_item: &NormItem, kind: MatchKind) -> bool {
        if base_item.kind == ItemKind::Macro && base_item.is_macro_def {
            return matches!(kind, MatchKind::Same | MatchKind::TestsOut);
        }
        if base_item.pin.is_some() {
            return matches!(kind, MatchKind::Same);
        }
        true
    }

    /// Stage 1: exact canonical-token matches with corresponding
    /// positions. The index omits the chain: a tests-out move changes it,
    /// and [`State::corresponds`] decides. Two passes — same positions
    /// first, then moves — keep the verdict independent of file order: a
    /// staying twin must win over a moved one.
    fn match_exact(&mut self) {
        let mut base_by_key: HashMap<(String, String, String), Vec<usize>> = HashMap::new();
        for (index, item) in self.base_items.iter().enumerate() {
            if self.base_consumed[index] {
                continue;
            }
            base_by_key
                .entry((
                    item.kind.word().to_owned(),
                    item.name.clone(),
                    item.norm.clone(),
                ))
                .or_default()
                .push(index);
        }
        self.match_exact_pass(&mut base_by_key, true);
        self.match_exact_pass(&mut base_by_key, false);
    }

    /// One stage-1 pass: same positions when `same_only`, moves otherwise.
    fn match_exact_pass(
        &mut self,
        base_by_key: &mut HashMap<(String, String, String), Vec<usize>>,
        same_only: bool,
    ) {
        for head_index in 0..self.head_items.len() {
            if self.head_consumed[head_index] || self.head_matched[head_index] {
                continue;
            }
            let head_item = self.head_items[head_index].clone();
            let key = (
                head_item.kind.word().to_owned(),
                head_item.name.clone(),
                head_item.norm.clone(),
            );
            let Some(candidates) = base_by_key.get_mut(&key) else {
                continue;
            };
            let position = self.pick_candidate(candidates, &head_item, same_only);
            let Some(position) = position else {
                continue;
            };
            let base_index = candidates.swap_remove(position);
            let kind = self
                .corresponds(&self.base_items[base_index], &head_item)
                .unwrap_or(MatchKind::Same);
            self.record_match(base_index, head_index, kind);
        }
    }

    /// Pick the first corresponding candidate. Only same positions
    /// qualify when `same_only`, only moves otherwise. No same-file
    /// preference is needed: same positions are same-file by definition,
    /// and moves never are.
    fn pick_candidate(
        &self,
        candidates: &[usize],
        head_item: &NormItem,
        same_only: bool,
    ) -> Option<usize> {
        candidates.iter().position(|base_index| {
            let base_item = &self.base_items[*base_index];
            !self.base_matched[*base_index]
                && self.corresponds(base_item, head_item).is_some_and(|kind| {
                    self.may_match(base_item, kind) && (kind == MatchKind::Same) == same_only
                })
        })
    }

    fn record_match(&mut self, base_index: usize, head_index: usize, kind: MatchKind) {
        self.base_matched[base_index] = true;
        self.head_matched[head_index] = true;
        self.base_twin[base_index] = Some(head_index);
        self.head_twin[head_index] = Some(base_index);
        self.match_kind[head_index] = kind;
    }

    /// Stage 2: visibility-insensitive matches where the widening follows
    /// R7 and the item moved between files. The index omits the chain
    /// like stage 1; correspondence still decides. When no candidate
    /// proves out but one cannot be decided (an unprovable parent module),
    /// the query refuses instead of guessing the twin.
    fn match_visibility(&mut self) -> Result<(), MoveError> {
        let mut base_by_key: HashMap<(String, String, String), Vec<usize>> = HashMap::new();
        for (index, item) in self.base_items.iter().enumerate() {
            if self.base_consumed[index] || self.base_matched[index] {
                continue;
            }
            base_by_key
                .entry((
                    item.kind.word().to_owned(),
                    item.name.clone(),
                    item.bare.clone(),
                ))
                .or_default()
                .push(index);
        }
        for head_index in 0..self.head_items.len() {
            if self.head_consumed[head_index] || self.head_matched[head_index] {
                continue;
            }
            let head_item = self.head_items[head_index].clone();
            let key = (
                head_item.kind.word().to_owned(),
                head_item.name.clone(),
                head_item.bare.clone(),
            );
            let Some(candidates) = base_by_key.get_mut(&key) else {
                continue;
            };
            let mut found: Option<(usize, usize, Vec<String>)> = None;
            let mut undecided: Option<(usize, String)> = None;
            for (position, base_index) in candidates.iter().enumerate() {
                let base_item = &self.base_items[*base_index];
                if self.base_matched[*base_index] {
                    continue;
                }
                let Some(kind) = self.corresponds(base_item, &head_item) else {
                    continue;
                };
                if matches!(kind, MatchKind::Same) || !self.may_match(base_item, kind) {
                    continue;
                }
                let nested =
                    strip_canons(kind, &self.nested_chains, &base_item.file, &head_item.file);
                match vis_transition(
                    base_item,
                    &head_item,
                    &self.opts.base_graph,
                    &self.base_loaded,
                    nested,
                ) {
                    VisVerdict::Ok(paths) => {
                        found = Some((position, *base_index, paths));
                        break;
                    }
                    VisVerdict::Unprovable(reason) => {
                        if undecided.is_none() {
                            undecided = Some((*base_index, reason));
                        }
                    }
                    VisVerdict::No => {}
                }
            }
            if found.is_none()
                && let Some((base_index, reason)) = undecided
            {
                let base_item = &self.base_items[base_index];
                return Err(MoveError::Unsupported {
                    file: base_item.file.clone(),
                    line: base_item.line,
                    kind: format!("cannot prove the parent module for pub(in …): {reason}"),
                });
            }
            if let Some((position, base_index, paths)) = found {
                candidates.swap_remove(position);
                for path in paths {
                    self.pub_in
                        .entry(self.base_items[base_index].file.clone())
                        .or_default()
                        .insert(path);
                }
                let kind = self
                    .corresponds(&self.base_items[base_index], &head_item)
                    .unwrap_or(MatchKind::Recipe);
                let detail = vis_transition_detail(&self.base_items[base_index], &head_item);
                self.allow(
                    AllowedKind::Visibility,
                    format!(
                        "{} {} @ {}:{} -> {}:{}",
                        head_item.kind.word(),
                        head_item.name,
                        self.base_items[base_index].file,
                        self.base_items[base_index].line,
                        head_item.file,
                        head_item.line
                    ),
                    detail,
                );
                self.record_match(base_index, head_index, kind);
            }
        }
        Ok(())
    }

    /// Stage 1b: rustfmt-normalised matches for moved pairs whose raw
    /// tokens differ only by rustfmt's own reflows at the new nesting
    /// (joined signatures, braced match arms, dropped trailing commas).
    /// The base span is formatted at the head chain depth and its canon
    /// compared with the head norm; an internal failure (rustfmt absent,
    /// unparseable synthesis, ambiguous re-extraction) leaves the pair to
    /// stage 3, so this stage only ever turns a [`ViolationKind::ChangedTokens`]
    /// into a match on exact normalised equality. Same-file pairs stay
    /// violations (an edit, not a move), pinned items stay pinned, and
    /// `mod` envelopes keep [`ViolationKind::ModChanged`]. Matches are
    /// silent (no allowlist row): the moved list carries the evidence.
    fn match_fmtnorm(&mut self) {
        let Some(rustfmt) = crate::fmtnorm::resolve_rustfmt() else {
            return;
        };
        let mut base_by_key: HashMap<(String, String), Vec<usize>> = HashMap::new();
        for (index, item) in self.base_items.iter().enumerate() {
            if self.base_consumed[index] || self.base_matched[index] {
                continue;
            }
            if item.pin.is_some() {
                continue;
            }
            if matches!(item.kind, ItemKind::Mod | ItemKind::Inner) {
                continue;
            }
            base_by_key
                .entry((item.kind.word().to_owned(), item.name.clone()))
                .or_default()
                .push(index);
        }
        for head_index in 0..self.head_items.len() {
            if self.head_consumed[head_index] || self.head_matched[head_index] {
                continue;
            }
            let head_item = self.head_items[head_index].clone();
            if matches!(head_item.kind, ItemKind::Mod | ItemKind::Inner) {
                continue;
            }
            let key = (head_item.kind.word().to_owned(), head_item.name.clone());
            let Some(candidates) = base_by_key.get_mut(&key) else {
                continue;
            };
            let mut found = None;
            for (position, base_index) in candidates.iter().enumerate() {
                let base_index = *base_index;
                if self.base_matched[base_index] {
                    continue;
                }
                let base_item = self.base_items[base_index].clone();
                let Some(kind) = self.corresponds(&base_item, &head_item) else {
                    continue;
                };
                if matches!(kind, MatchKind::Same) || !self.may_match(&base_item, kind) {
                    continue;
                }
                let cache_key = (base_index, head_item.chain.len());
                if !self.fmt_cache.contains_key(&cache_key) {
                    let text = self.base_texts.get(&base_item.file).cloned();
                    let normalised = text.and_then(|held| {
                        crate::fmtnorm::normalized_canon(&held, &base_item, &head_item, &rustfmt)
                    });
                    self.fmt_cache.insert(cache_key, normalised);
                }
                let hit = self
                    .fmt_cache
                    .get(&cache_key)
                    .is_some_and(|normalised| *normalised == Some(head_item.norm.clone()));
                if hit {
                    found = Some((position, base_index, kind));
                    break;
                }
            }
            if let Some((position, base_index, kind)) = found {
                candidates.swap_remove(position);
                self.record_match(base_index, head_index, kind);
            }
        }
    }

    /// Refuse when a recipe-moved item holds a string literal that may
    /// encode a module path: derives and other macros can interpret
    /// such strings as paths, which re-resolve after the move. Same
    /// Recipe-only scope as [`State::check_moved_super`]: tests-out
    /// moves preserve the module path, so encoded paths there resolve
    /// identically and stay exempt.
    fn check_moved_encoded(&self) -> Result<(), MoveError> {
        for (base_index, base_item) in self.base_items.iter().enumerate() {
            let Some(head_index) = self.base_twin[base_index] else {
                continue;
            };
            if self.match_kind[head_index] != MatchKind::Recipe {
                continue;
            }
            let head_item = &self.head_items[head_index];
            if base_item.has_encoded_path || head_item.has_encoded_path {
                return Err(MoveError::Unsupported {
                    file: head_item.file.clone(),
                    line: head_item.line,
                    kind: format!(
                        "encoded module path in a string literal of moved {} {} (macro interpretation unprovable)",
                        head_item.kind.word(),
                        head_item.name,
                    ),
                });
            }
        }
        Ok(())
    }

    /// Refuse when a recipe-moved item holds a parent-denoting `super`:
    /// the path rebases to a different scope and no helper proof is
    /// attempted. Tests-out moves preserve the module path, so their
    /// `super` uses are unaffected and exempt.
    fn check_moved_super(&self) -> Result<(), MoveError> {
        for (base_index, base_item) in self.base_items.iter().enumerate() {
            let Some(head_index) = self.base_twin[base_index] else {
                continue;
            };
            if self.match_kind[head_index] != MatchKind::Recipe {
                continue;
            }
            let head_item = &self.head_items[head_index];
            if base_item.has_super_path || head_item.has_super_path {
                return Err(MoveError::Unsupported {
                    file: head_item.file.clone(),
                    line: head_item.line,
                    kind: format!(
                        "super path segment in moved {} {} (rebasing unprovable)",
                        head_item.kind.word(),
                        head_item.name,
                    ),
                });
            }
        }
        Ok(())
    }

    /// Refuse nested recipe twins outside the provable allowlist. The
    /// visibility proof alone does not preserve the module namespace:
    /// a wrong-module facade loses public paths, and a removed name
    /// rebinds residual callers through the prelude or a glob import.
    /// Direct pairs are untouched: only twins on a nested declaration
    /// pair gate here. Runs after use classification, which records
    /// the covering imports this consults.
    fn check_nested_provable(&self) -> Result<(), MoveError> {
        for (base_index, base_item) in self.base_items.iter().enumerate() {
            let Some(head_index) = self.base_twin[base_index] else {
                continue;
            };
            if self.match_kind[head_index] != MatchKind::Recipe {
                continue;
            }
            let head_item = &self.head_items[head_index];
            let pair = (base_item.file.clone(), head_item.file.clone());
            let Some(canons) = self.nested_chains.get(&pair) else {
                continue;
            };
            self.nested_twin_provable(base_item, head_item, canons)?;
        }
        Ok(())
    }

    /// One nested twin against the allowlist: a path-addressable item
    /// from inside the declaration module, with its namespace restored
    /// by a same-module covering import, or all-private with nothing
    /// residual left behind. Every other shape refuses.
    fn nested_twin_provable(
        &self,
        base: &NormItem,
        head: &NormItem,
        canons: &[String],
    ) -> Result<(), MoveError> {
        // Empty containers carry no names; their members gate alone.
        if matches!(base.kind, ItemKind::Impl | ItemKind::Extern) {
            return Ok(());
        }
        // Inherent members resolve through their type, never the
        // module namespace, so no covering import can name them; the
        // allowlist admits no member shape.
        if matches!(
            base.kind,
            ItemKind::Method | ItemKind::AssocConst | ItemKind::AssocType | ItemKind::AssocMacro
        ) {
            return Err(nested_refusal(
                head,
                format!(
                    "inherent member `{}` cannot be re-imported into its base module",
                    base.name
                ),
            ));
        }
        // Extern members likewise cannot be re-imported by name.
        if matches!(
            base.kind,
            ItemKind::ExternFn
                | ItemKind::ExternStatic
                | ItemKind::ExternType
                | ItemKind::ExternMacro
        ) {
            return Err(nested_refusal(
                head,
                format!(
                    "extern member `{}` cannot be re-imported into its base module",
                    base.name
                ),
            ));
        }
        // Macros, uses, inner attributes and extern crates are outside
        // the allowlist entirely: their meaning is scope-sensitive in
        // ways no import restores.
        if matches!(
            base.kind,
            ItemKind::Macro | ItemKind::Use | ItemKind::Inner | ItemKind::ExternCrate
        ) {
            return Err(nested_refusal(
                head,
                format!(
                    "{} `{}` is outside the nested allowlist",
                    base.kind.word(),
                    base.name
                ),
            ));
        }
        // Trait members ride their trait: the import names the trait,
        // never the member.
        let Some((lookup, lookup_vis)) = nested_lookup(base) else {
            return Err(nested_refusal(
                head,
                format!("trait member `{}` has no trait frame to ride", base.name),
            ));
        };
        // The item must come from inside the declaration ancestry: a
        // facade in the declaration module cannot recreate a path from
        // anywhere else.
        let base_mods = mod_canon_chain(&base.chain);
        let want: Vec<&str> = canons.iter().map(String::as_str).collect();
        if base_mods != want {
            return Err(nested_refusal(
                head,
                format!(
                    "{} `{}` moved from outside the declaration module",
                    base.kind.word(),
                    base.name
                ),
            ));
        }
        // The namespace must be restored in the base module, or the
        // item must be unobservable anywhere else: all-private with
        // nothing residual left behind. The import carries the base
        // visibility, or — for free items only — the head visibility
        // the transition proved exactly equal (a
        // `pub(super)`-to-`pub(in …)` re-expression keeps its exact
        // import; member twins never prove their container's
        // visibility, so members stay base-exact).
        let member = matches!(
            base.kind,
            ItemKind::TraitFn | ItemKind::TraitConst | ItemKind::TraitType | ItemKind::TraitMacro
        );
        let head_lookup_vis = nested_lookup(head).map(|(_, vis)| vis);
        let stem = file_stem(&head.file);
        let covered = nested_import_covers(
            &self.helper_named,
            &self.facade_seen,
            &base.file,
            stem,
            &lookup,
            &lookup_vis,
            &base_mods,
        ) || (!member
            && head_lookup_vis.is_some_and(|vis| {
                vis != lookup_vis
                    && nested_import_covers(
                        &self.helper_named,
                        &self.facade_seen,
                        &base.file,
                        stem,
                        &lookup,
                        &vis,
                        &base_mods,
                    )
            }));
        if covered {
            return Ok(());
        }
        let all_private = lookup_vis == VisDetail::Private
            && base.vis == VisDetail::Private
            && base.field_vis.iter().all(|vis| *vis == VisDetail::Private);
        if all_private
            && !nested_has_residuals(
                &self.base_items,
                &self.base_twin,
                &self.match_kind,
                &self.head_items,
                &base.file,
                &head.file,
                canons,
            )
        {
            return Ok(());
        }
        Err(nested_refusal(
            head,
            format!(
                "{} `{}` needs a same-module re-import",
                base.kind.word(),
                base.name
            ),
        ))
    }

    /// Stage 3: classify every unmatched base item into its typed
    /// violation, pairing with an unmatched head twin of the same kind
    /// and name when one exists.
    fn classify(&mut self) -> Result<(), MoveError> {
        // `super::name` segments used by items that moved out of each
        // root: the need-proof behind a root helper import. Only recipe
        // matches count: R8 applies when an item descends one module
        // level, while a tests-out extraction preserves the module path,
        // so its `super::` uses prove nothing. Twins paired below for
        // violations prove nothing either.
        let mut moved_super: HashMap<String, HashSet<String>> = HashMap::new();
        for (base_index, item) in self.base_items.iter().enumerate() {
            let Some(head_index) = self.base_twin[base_index] else {
                continue;
            };
            if matches!(self.match_kind[head_index], MatchKind::Recipe) {
                moved_super
                    .entry(item.file.clone())
                    .or_default()
                    .extend(item.super_uses.iter().cloned());
            }
        }
        let mut head_by_name: HashMap<(String, String), Vec<usize>> = HashMap::new();
        for (index, item) in self.head_items.iter().enumerate() {
            if !self.head_consumed[index] && !self.head_matched[index] {
                head_by_name
                    .entry((item.kind.word().to_owned(), item.name.clone()))
                    .or_default()
                    .push(index);
            }
        }
        for base_index in 0..self.base_items.len() {
            if self.base_consumed[base_index] || self.base_matched[base_index] {
                continue;
            }
            let base_item = self.base_items[base_index].clone();
            if base_item.kind == ItemKind::Use {
                self.violate(
                    ViolationKind::UseChanged,
                    base_item.describe(),
                    format!("removed use `{}`", base_item.extra),
                );
                continue;
            }
            let key = (base_item.kind.word().to_owned(), base_item.name.clone());
            let twin = self.pick_twin(&head_by_name, &key, &base_item);
            let Some(head_index) = twin else {
                self.violate(ViolationKind::Missing, base_item.describe(), String::new());
                continue;
            };
            let head_item = self.head_items[head_index].clone();
            self.head_matched[head_index] = true;
            self.base_matched[base_index] = true;
            self.base_twin[base_index] = Some(head_index);
            self.head_twin[head_index] = Some(base_index);
            self.classify_pair(&base_item, &head_item);
        }
        self.classify_head_leftovers(&moved_super)?;
        self.check_moved_impl_headers()?;
        self.check_moved_variant_vis()?;
        self.check_child_uses(&moved_super)?;
        self.check_facades_present();
        self.check_pub_in_paths();
        self.check_nested_provable()?;
        Ok(())
    }

    /// Classify one same-kind-and-name pair.
    fn classify_pair(&mut self, base_item: &NormItem, head_item: &NormItem) {
        let site = format!(
            "{} {} @ {}:{} -> {}:{}",
            head_item.kind.word(),
            head_item.name,
            base_item.file,
            base_item.line,
            head_item.file,
            head_item.line
        );
        if base_item.kind == ItemKind::Mod {
            self.violate(
                ViolationKind::ModChanged,
                site,
                format!(
                    "[{}] -> [{}]",
                    show_chain(&base_item.chain),
                    show_chain(&head_item.chain)
                ),
            );
            return;
        }
        // Same tokens: the pair differs only in position. Same file and
        // chain would have matched exactly, so this is an envelope change
        // (or a forbidden file change for macro definitions and pins).
        if base_item.norm == head_item.norm {
            let moved = base_item.file != head_item.file;
            if moved && base_item.kind == ItemKind::Macro && base_item.is_macro_def {
                self.violate(
                    ViolationKind::MacroMoved,
                    site,
                    "macro definition changed files outside a tests-out extraction".to_owned(),
                );
                return;
            }
            if moved && let Some(reason) = base_item.pin.as_ref() {
                self.violate(
                    ViolationKind::PinnedMoved,
                    site,
                    format!("pinned item ({}) changed files", reason.detail()),
                );
                return;
            }
            let detail = if chain_key(&base_item.chain) == chain_key(&head_item.chain) {
                "same envelope, files do not correspond".to_owned()
            } else {
                format!(
                    "[{}] -> [{}]",
                    show_chain(&base_item.chain),
                    show_chain(&head_item.chain)
                )
            };
            self.violate(ViolationKind::EnvelopeChanged, site, detail);
            return;
        }
        // Same bare tokens with different norms differ only in item or
        // field visibilities: a rejected or unmoved widening.
        if base_item.bare == head_item.bare {
            self.violate(
                ViolationKind::VisibilityWidened,
                site,
                vis_transition_detail(base_item, head_item),
            );
            return;
        }
        self.violate(ViolationKind::ChangedTokens, site, String::new());
    }

    /// Pick an unmatched head twin of the same kind and name, preferring
    /// the base item's own file.
    fn pick_twin(
        &self,
        head_by_name: &HashMap<(String, String), Vec<usize>>,
        key: &(String, String),
        base_item: &NormItem,
    ) -> Option<usize> {
        let candidates = head_by_name.get(key)?;
        candidates
            .iter()
            .find(|index| {
                !self.head_matched[**index] && self.head_items[**index].file == base_item.file
            })
            .or_else(|| candidates.iter().find(|index| !self.head_matched[**index]))
            .copied()
    }

    /// Classify unmatched head items: allowed `use` forms, new impl
    /// headers, or `Added` / `ModChanged`.
    fn classify_head_leftovers(
        &mut self,
        moved_super: &HashMap<String, HashSet<String>>,
    ) -> Result<(), MoveError> {
        let base_headers = base_header_canons(&self.base_items);
        for head_index in 0..self.head_items.len() {
            if self.head_consumed[head_index] || self.head_matched[head_index] {
                continue;
            }
            let head_item = self.head_items[head_index].clone();
            match head_item.kind {
                ItemKind::Use => self.classify_new_use(&head_item, moved_super)?,
                ItemKind::Mod => {
                    self.violate(
                        ViolationKind::ModChanged,
                        head_item.describe(),
                        "new module structure outside the recipe forms".to_owned(),
                    );
                }
                ItemKind::Impl | ItemKind::Extern | ItemKind::Trait
                    if base_headers.contains(&head_item.norm) =>
                {
                    if head_item.kind == ItemKind::Impl {
                        self.check_new_impl_header(&head_item)?;
                    }
                    self.allow(
                        AllowedKind::NewImplHeader,
                        head_item.describe(),
                        "header equals a base header".to_owned(),
                    );
                }
                _ => {
                    self.violate(ViolationKind::Added, head_item.describe(), String::new());
                }
            }
        }
        Ok(())
    }

    /// Classify one added `use`: facade and helper forms are allowed,
    /// everything else is `UseChanged`.
    fn classify_new_use(
        &mut self,
        head_item: &NormItem,
        moved_super: &HashMap<String, HashSet<String>>,
    ) -> Result<(), MoveError> {
        let site = format!("use @ {}:{}", head_item.file, head_item.line);
        let detail = format!("`{}`", head_item.extra);
        let is_child = self.children.contains_key(&head_item.file);
        let class = self.classify_use(head_item, is_child, moved_super)?;
        match class {
            UseClass::FacadeChild => {
                self.allow(AllowedKind::Facade, site, detail);
            }
            UseClass::FacadeRoot { child } => {
                self.allow(
                    AllowedKind::Facade,
                    site,
                    format!("{detail} for child {child}"),
                );
            }
            UseClass::HelperSuper { names } => {
                self.allow(
                    AllowedKind::RootHelperImport,
                    site,
                    format!("{detail} names {}", names.join(", ")),
                );
            }
            UseClass::HelperNamed { child, name } => {
                self.allow(
                    AllowedKind::RootHelperImport,
                    site,
                    format!("{detail} for child {child} name {name}"),
                );
            }
            UseClass::Other(reason) => {
                self.violate(
                    ViolationKind::UseChanged,
                    site,
                    format!("{detail} ({reason})"),
                );
            }
        }
        Ok(())
    }

    /// Every `use` in a child must be exactly the facade line, even when
    /// it matched a base twin (unmatched ones are already classified).
    /// The exception is a verbatim move through a tests-out extraction:
    /// the module path is unchanged, so its imports keep working
    /// identically (R6 allows every moved `use`; only new lines must be
    /// the facade). A recipe move changes the module path, so moved
    /// imports there still fail.
    /// Import obligations of moved impl headers: every header name
    /// the source file provides must still resolve in the target
    /// file (defined or imported there), else the moved header
    /// dangles and the proof refuses. Members carry their impl
    /// frame's header names; positions under an inline module are
    /// out of file scope and skipped.
    fn check_moved_impl_headers(&self) -> Result<(), MoveError> {
        let mut base_scopes: HashMap<String, FileScope> = HashMap::new();
        let mut head_scopes: HashMap<String, FileScope> = HashMap::new();
        for (head_index, head_item) in self.head_items.iter().enumerate() {
            if head_item.header_names.is_empty() {
                continue;
            }
            if !matches!(
                self.match_kind[head_index],
                MatchKind::Recipe | MatchKind::TestsOut
            ) {
                continue;
            }
            let Some(base_index) = self.head_twin[head_index] else {
                continue;
            };
            let base_item = &self.base_items[base_index];
            if base_item.file == head_item.file {
                continue;
            }
            if [&base_item, &head_item].iter().any(|item| {
                item.chain
                    .iter()
                    .any(|frame| frame.container == Container::Mod)
            }) {
                continue;
            }
            let source = base_scopes
                .entry(base_item.file.clone())
                .or_insert_with(|| file_scope_strict(&self.base_items, &[], &base_item.file));
            let target = head_scopes
                .entry(head_item.file.clone())
                .or_insert_with(|| {
                    file_scope_target(
                        &self.head_items,
                        &self.scope_items,
                        &head_item.file,
                        &self.scoped_rels(),
                        &self.opts.head_graph,
                    )
                });
            for name in &head_item.header_names {
                if source.contains(name) && !target.contains(name) {
                    return Err(refusal(
                        &head_item.file,
                        head_item.line,
                        &format!(
                            "impl header names `{name}` from {} without an import in {}",
                            base_item.file, head_item.file
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Import obligations of a new impl header: the header equals a
    /// base header, so its names must resolve in the new file
    /// whenever they resolve where the header came from.
    fn check_new_impl_header(&self, head_item: &NormItem) -> Result<(), MoveError> {
        if head_item
            .chain
            .iter()
            .any(|frame| frame.container == Container::Mod)
        {
            return Ok(());
        }
        let source_file = self
            .base_items
            .iter()
            .find(|item| item.norm == head_item.norm)
            .map(|item| item.file.clone())
            .or_else(|| {
                self.base_items
                    .iter()
                    .find(|item| {
                        item.chain.iter().any(|frame| {
                            frame.container == Container::Impl && frame.canon == head_item.norm
                        })
                    })
                    .map(|item| item.file.clone())
            });
        let Some(source_file) = source_file else {
            return Ok(());
        };
        let source = file_scope_strict(&self.base_items, &[], &source_file);
        let target = file_scope_target(
            &self.head_items,
            &self.scope_items,
            &head_item.file,
            &self.scoped_rels(),
            &self.opts.head_graph,
        );
        for name in &head_item.header_names {
            if source.contains(name) && !target.contains(name) {
                return Err(refusal(
                    &head_item.file,
                    head_item.line,
                    &format!(
                        "impl header names `{name}` from {source_file} without an import in {}",
                        head_item.file
                    ),
                ));
            }
        }
        Ok(())
    }

    /// Visibility qualifiers on moved enum variant fields: syn
    /// parses them but rustc rejects them, so any move carrying one
    /// (on either side) refuses instead of proving a transition over
    /// illegal code.
    fn check_moved_variant_vis(&self) -> Result<(), MoveError> {
        for (head_index, head_item) in self.head_items.iter().enumerate() {
            if head_item.kind != ItemKind::Enum {
                continue;
            }
            if !matches!(
                self.match_kind[head_index],
                MatchKind::Recipe | MatchKind::TestsOut
            ) {
                continue;
            }
            let Some(base_index) = self.head_twin[head_index] else {
                continue;
            };
            let base_item = &self.base_items[base_index];
            if base_item.file == head_item.file {
                continue;
            }
            if head_item.has_variant_vis || base_item.has_variant_vis {
                return Err(refusal(
                    &head_item.file,
                    head_item.line,
                    "enum variant field carries a visibility qualifier (rustc rejects it)",
                ));
            }
        }
        Ok(())
    }

    /// Rels whose items scope proofs may use: compared head files
    /// plus scope-only scaffolding.
    fn scoped_rels(&self) -> HashSet<String> {
        self.head_rels.union(&self.scope_rels).cloned().collect()
    }

    fn check_child_uses(
        &mut self,
        moved_super: &HashMap<String, HashSet<String>>,
    ) -> Result<(), MoveError> {
        for head_index in 0..self.head_items.len() {
            if self.head_consumed[head_index] || !self.head_matched[head_index] {
                continue;
            }
            if self.match_kind[head_index] == MatchKind::TestsOut {
                continue;
            }
            let head_item = self.head_items[head_index].clone();
            if head_item.kind != ItemKind::Use || !self.children.contains_key(&head_item.file) {
                continue;
            }
            let class = self.classify_use(&head_item, true, moved_super)?;
            if !matches!(class, UseClass::FacadeChild) {
                self.violate(
                    ViolationKind::UseChanged,
                    format!("use @ {}:{}", head_item.file, head_item.line),
                    format!("non-facade use `{}` in a child", head_item.extra),
                );
            }
        }
        Ok(())
    }

    /// Every recipe child with externally visible content needs a root glob
    /// or an exact named import for each such entry; otherwise root paths
    /// narrow silently (E0603 downstream). Tests-out children preserve
    /// their module path, so omission there is always fine.
    fn check_facades_present(&mut self) {
        let mut pairs: Vec<(String, String)> = self
            .recipe_pairs
            .iter()
            .map(|(root, child)| (root.clone(), child.clone()))
            .collect();
        pairs.sort();
        for (root, child) in pairs {
            let stem = file_stem(&child).to_owned();
            if self.facade_seen.contains_key(&(root.clone(), stem.clone())) {
                continue;
            }
            let mut uncovered: Vec<String> = Vec::new();
            for entry in coverage_entries(&self.head_items, &child) {
                if !matches!(
                    entry.vis,
                    VisDetail::Pub | VisDetail::Crate | VisDetail::InPath(_)
                ) {
                    continue;
                }
                if !self.helper_named.contains_key(&(
                    root.clone(),
                    stem.clone(),
                    entry.name.clone(),
                )) && !uncovered.contains(&entry.name)
                {
                    uncovered.push(entry.name);
                }
            }
            if !uncovered.is_empty() {
                uncovered.sort();
                self.violate(
                    ViolationKind::UseChanged,
                    child,
                    format!(
                        "root facade missing for externally visible items: {}",
                        uncovered.join(", "),
                    ),
                );
            }
        }
    }

    /// All `pub(in …)` forms introduced for one root must name one path;
    /// the report prints it.
    fn check_pub_in_paths(&mut self) {
        let mut roots: Vec<String> = self.pub_in.keys().cloned().collect();
        roots.sort();
        for root in &roots {
            let (count, joined) = match self.pub_in.get(root) {
                Some(paths) => {
                    let mut sorted: Vec<&str> = paths.iter().map(String::as_str).collect();
                    sorted.sort();
                    (sorted.len(), sorted.join(", "))
                }
                None => continue,
            };
            if count > 1 {
                self.violate(
                    ViolationKind::VisibilityWidened,
                    root.clone(),
                    format!("two pub(in …) paths for one root: {joined}"),
                );
            }
        }
    }

    /// Run every stage and assemble the report.
    fn finish(
        &mut self,
        base_files: &[Collected],
        head_files: &[Collected],
        base_rels: &HashSet<&str>,
        head_rels: &HashSet<&str>,
    ) -> Result<MoveReport, MoveError> {
        self.match_exact();
        self.match_visibility()?;
        self.match_fmtnorm();
        self.check_moved_super()?;
        self.check_moved_encoded()?;
        self.classify()?;
        self.compare_comments(base_files, head_files);
        let inner_dropped = self
            .head_items
            .iter()
            .enumerate()
            .filter(|(index, item)| self.head_consumed[*index] && item.kind == ItemKind::Inner)
            .count();
        let mut files: Vec<ChangedFile> = Vec::new();
        for file in base_files {
            if head_rels.contains(file.rel.as_str()) {
                files.push(ChangedFile {
                    path: file.rel.clone(),
                    status: "modified".to_owned(),
                });
            } else {
                files.push(ChangedFile {
                    path: file.rel.clone(),
                    status: "deleted".to_owned(),
                });
            }
        }
        for file in head_files {
            if !base_rels.contains(file.rel.as_str()) {
                files.push(ChangedFile {
                    path: file.rel.clone(),
                    status: "added".to_owned(),
                });
            }
        }
        files.sort_by(|left, right| left.path.cmp(&right.path));
        let mut moved = Vec::new();
        let mut renamed_tests = Vec::new();
        for (base_index, item) in self.base_items.iter().enumerate() {
            let Some(head_index) = self.base_twin[base_index] else {
                continue;
            };
            let head_item = &self.head_items[head_index];
            if item.file == head_item.file {
                continue;
            }
            moved.push(MovedItem {
                kind: item.kind.word().to_owned(),
                name: item.name.clone(),
                from: item.file.clone(),
                to: head_item.file.clone(),
            });
            if self.match_kind[head_index] == MatchKind::Recipe
                && head_item.is_test
                && matches!(head_item.kind, ItemKind::Fn | ItemKind::Method)
            {
                renamed_tests.push(RenamedTest {
                    file: head_item.file.clone(),
                    added_segment: file_stem(&head_item.file).to_owned(),
                    name: head_item.name.clone(),
                });
            }
        }
        moved.sort_by(|left, right| {
            (&left.from, &left.to, &left.kind, &left.name).cmp(&(
                &right.from,
                &right.to,
                &right.kind,
                &right.name,
            ))
        });
        renamed_tests
            .sort_by(|left, right| (&left.file, &left.name).cmp(&(&right.file, &right.name)));
        self.allowed
            .sort_by(|left, right| (&left.site, &left.detail).cmp(&(&right.site, &right.detail)));
        self.violations
            .sort_by(|left, right| (&left.site, &left.detail).cmp(&(&right.site, &right.detail)));
        let mut pub_in_paths = BTreeMap::new();
        for (root, paths) in &self.pub_in {
            if paths.len() == 1 {
                let path = paths.iter().next().expect("single path");
                pub_in_paths.insert(root.clone(), path.clone());
            }
        }
        let move_only = self.violations.is_empty();
        Ok(MoveReport {
            schema: SCHEMA.to_owned(),
            base: self.opts.base_rev.clone(),
            head: self.opts.head_rev.clone(),
            files,
            items_base: self.base_items.len(),
            items_head: self.head_items.len() - inner_dropped,
            moved,
            allowed: std::mem::take(&mut self.allowed),
            renamed_tests,
            pub_in_paths,
            violations: std::mem::take(&mut self.violations),
            move_only,
        })
    }

    /// Compare non-doc comments as a multiset of texts over the file set.
    /// New files skip the line comments on lines 1 and 2 (the SPDX pair,
    /// validated through the header check).
    fn compare_comments(&mut self, base_files: &[Collected], head_files: &[Collected]) {
        let mut base_counts: HashMap<&str, Vec<(String, usize)>> = HashMap::new();
        for file in base_files {
            for comment in &file.comments {
                base_counts
                    .entry(comment.text.as_str())
                    .or_default()
                    .push((file.rel.clone(), comment.line));
            }
        }
        for file in head_files {
            let is_new = self.new_files.contains(&file.rel);
            for comment in &file.comments {
                if is_new && comment.line <= 2 && comment.text.starts_with("//") {
                    continue;
                }
                let entry = base_counts.entry(comment.text.as_str()).or_default();
                if entry.is_empty() {
                    self.violate(
                        ViolationKind::CommentLost,
                        format!("comment @ {}:{}", file.rel, comment.line),
                        format!("gained `{}`", abridge(&comment.text)),
                    );
                } else {
                    entry.pop();
                }
            }
        }
        for (text, sites) in &base_counts {
            for (file, line) in sites {
                self.violate(
                    ViolationKind::CommentLost,
                    format!("comment @ {file}:{line}"),
                    format!("lost `{}`", abridge(text)),
                );
            }
        }
    }
}

/// The verdict of one R7 visibility check.
#[derive(Debug, Clone, PartialEq, Eq)]
enum VisVerdict {
    /// An R7 transition, with the introduced `pub(in …)` paths.
    Ok(Vec<String>),
    /// Not an R7 transition.
    No,
    /// A `pub(super)`-to-`pub(in …)` transition whose parent module cannot
    /// be proven, with the reason.
    Unprovable(String),
}

/// Declaration canons to strip for a visibility check: the nested
/// recipe entry when the match is a recipe correspondence, never for
/// tests-out extractions (the extracted module scopes the item) even
/// if a pathological pair sat in both tables.
fn strip_canons<'a>(
    kind: MatchKind,
    nested_chains: &'a HashMap<(String, String), Vec<String>>,
    base_file: &str,
    head_file: &str,
) -> Option<&'a [String]> {
    if kind == MatchKind::Recipe {
        nested_chains
            .get(&(base_file.to_owned(), head_file.to_owned()))
            .map(Vec::as_slice)
    } else {
        None
    }
}

/// Check one R7 visibility transition, collecting introduced `pub(in …)`
/// paths. Equal visibilities always pass; only private-to-`pub(super)`
/// and `pub(super)`-to-the-exact-parent-`pub(in …)` widen. A definite
/// breach beats an unprovable pair: refusal needs every pair to be
/// acceptable-or-unprovable with at least one unprovable.
///
/// `nested` carries the recipe declaration-chain canons (outermost
/// first) for a nested recipe correspondence, `None` otherwise — in
/// particular never for tests-out extractions, whose extracted module
/// frame must keep refusing. When the base chain strips exactly to
/// the head chain past the declaration chain, the
/// private-to-`pub(super)` check runs on the residual chain: the
/// stripped frames name the child's own ancestry, so only a surviving
/// inline module widens. When a nested entry exists but the strip
/// fails, the pair proves nothing about a nested child: the check
/// fails closed instead of evaluating the raw chain as if the child
/// were direct.
fn vis_transition(
    base: &NormItem,
    head: &NormItem,
    base_graph: &ModuleGraph,
    base_loaded: &HashSet<String>,
    nested: Option<&[String]>,
) -> VisVerdict {
    let root = base.file.as_str();
    let (strip, nested_unstripped) = match nested {
        Some(canons) if chain_strips_to(&base.chain, canons, &head.chain) => (canons.len(), false),
        Some(_) => (0, true),
        None => (0, false),
    };
    let mut paths = Vec::new();
    let mut unprovable: Option<String> = None;
    for pair in
        std::iter::once((&base.vis, &head.vis)).chain(base.field_vis.iter().zip(&head.field_vis))
    {
        match vis_pair(
            pair.0,
            pair.1,
            root,
            &base.chain,
            strip,
            nested_unstripped,
            base_graph,
            base_loaded,
        ) {
            VisVerdict::Ok(mut found) => paths.append(&mut found),
            VisVerdict::No => return VisVerdict::No,
            VisVerdict::Unprovable(reason) => {
                if unprovable.is_none() {
                    unprovable = Some(reason);
                }
            }
        }
    }
    if base.field_vis.len() != head.field_vis.len() {
        return VisVerdict::No;
    }
    if let Some(reason) = unprovable {
        return VisVerdict::Unprovable(reason);
    }
    VisVerdict::Ok(paths)
}

/// Check one visibility pair: equal, private-to-`pub(super)` with no
/// residual inline module past the stripped declaration chain, or
/// `pub(super)`-to-exactly-the-parent-`pub(in …)`. `pub(crate)`,
/// `pub(in …)` and `pub` stay identical; nothing else is R7.
///
/// `strip` counts leading declaration-chain frames of a nested recipe
/// correspondence to skip in the private-to-`pub(super)` arm only
/// (the `pub(super)`-to-`pub(in …)` arm proves the parent from the raw
/// chain). `nested_unstripped` marks a nested entry whose strip
/// failed: the arm refuses outright, since the raw chain proves
/// nothing about a nested child. A strip past the chain end likewise
/// refuses: both are validation failures, never fallbacks.
#[allow(clippy::too_many_arguments)] // One visibility transition: the pair, its scope proof inputs, and the loader graph facts, forwarded exactly.
fn vis_pair(
    before: &VisDetail,
    after: &VisDetail,
    root: &str,
    chain: &[EnvelopeFrame],
    strip: usize,
    nested_unstripped: bool,
    graph: &ModuleGraph,
    loaded: &HashSet<String>,
) -> VisVerdict {
    if before == after {
        return VisVerdict::Ok(Vec::new());
    }
    match (before, after) {
        (VisDetail::Private, VisDetail::Super) => {
            // R7 re-expression, never widening: a private item scoped
            // to the file module (or behind transparent
            // `impl`/`extern`/`trait` containers) is named exactly by
            // the child's `pub(super)`. A nested recipe declaration
            // contributes its own ancestry, which strips first: past
            // the declaration chain the residual must again be
            // transparent-only. Any surviving inline `mod` — same-file
            // nesting, a residual module under a nested declaration,
            // or an extracted tests module — scopes the item narrower
            // than the `pub(super)` it would gain: a widening. A
            // nested entry whose chain fails to strip proves nothing
            // about the residual (the item never sat inside the
            // declaration ancestry), and neither does a strip longer
            // than the chain: both refuse instead of evaluating the
            // raw chain as if the child were direct.
            if nested_unstripped {
                return VisVerdict::No;
            }
            let Some(residual) = chain.get(strip..) else {
                return VisVerdict::No;
            };
            if residual
                .iter()
                .any(|frame| frame.container == Container::Mod)
            {
                VisVerdict::No
            } else {
                VisVerdict::Ok(Vec::new())
            }
        }
        (VisDetail::Super, VisDetail::InPath(path)) => {
            match expected_parent_module(root, chain, graph, loaded) {
                ParentProof::Known(expected) if normalize_in_path(path) == expected => {
                    VisVerdict::Ok(vec![path.clone()])
                }
                ParentProof::Known(_) | ParentProof::NoParent => VisVerdict::No,
                ParentProof::Unknown(reason) => VisVerdict::Unprovable(reason),
            }
        }
        _ => VisVerdict::No,
    }
}

/// How the parent module of a root is known.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ParentProof {
    /// The exact expected `pub(in …)` path (normalized, no whitespace).
    Known(String),
    /// The root is a crate root: no parent module exists.
    NoParent,
    /// The module position cannot be proven, with the reason.
    Unknown(String),
}

/// The parent module of the base item in root `root`, proven from
/// the base loader graph plus the item's own inline-module chain:
/// the proven file module extended by the `Mod` frames, minus the
/// last segment (`impl`, `extern` and `trait` frames do not move the
/// module). A `pub(super)` in the file body proves the file's parent
/// as before; one frame deeper proves the file's own module. A lone
/// crate segment has no parent; loaded files, substituted or
/// conditional chains, disagreeing loaders and unreached files
/// cannot be proven: the caller refuses instead of guessing from
/// the filename.
fn expected_parent_module(
    root: &str,
    chain: &[EnvelopeFrame],
    graph: &ModuleGraph,
    loaded: &HashSet<String>,
) -> ParentProof {
    if loaded.contains(root) {
        return ParentProof::Unknown(format!("{root} is #[path]-loaded"));
    }
    let mut enclosing = match graph.module_path(root) {
        ModulePathProof::Known(path) => path,
        ModulePathProof::Unknown(reason) => return ParentProof::Unknown(reason),
    };
    for frame in chain {
        if frame.container == Container::Mod {
            enclosing.push(frame.name.clone());
        }
    }
    if enclosing.len() < 2 {
        return ParentProof::NoParent;
    }
    enclosing.pop();
    ParentProof::Known(enclosing.join("::"))
}

/// Normalize a `pub(in …)` path for comparison: whitespace is not
/// significant in the rendered token stream.
fn normalize_in_path(path: &str) -> String {
    path.chars().filter(|cell| !cell.is_whitespace()).collect()
}

/// The rel of the tied child of `root` with stem `name`, if one exists.
/// Exact placement makes it unique.
fn tied_child_rel<'a>(
    children: &'a HashMap<String, String>,
    root: &str,
    name: &str,
) -> Option<&'a String> {
    children
        .iter()
        .find(|(child, tied)| tied == &root && file_stem(child) == name)
        .map(|(child, _)| child)
}

/// True when a `self::child` use written in `use_chain` resolves to
/// the tied child: the use's enclosing module path (inline `mod`
/// frames, outermost first) must equal the declaration chain
/// (`None` = a top-level declaration). Non-module frames never
/// affect `self` resolution, so only `Mod` frames compare.
fn facade_use_targets_child(use_chain: &[EnvelopeFrame], decl_canons: Option<&[String]>) -> bool {
    let use_mods: Vec<&str> = use_chain
        .iter()
        .filter(|frame| frame.container == Container::Mod)
        .map(|frame| frame.canon.as_str())
        .collect();
    match decl_canons {
        None => use_mods.is_empty(),
        Some(canons) => use_mods == canons.iter().map(String::as_str).collect::<Vec<_>>(),
    }
}

/// The enclosing module path as envelope canons, outermost first.
/// Non-module frames never affect module resolution, so only `Mod`
/// frames compare (the same projection as
/// [`facade_use_targets_child`]).
fn mod_canon_chain(chain: &[EnvelopeFrame]) -> Vec<&str> {
    chain
        .iter()
        .filter(|frame| frame.container == Container::Mod)
        .map(|frame| frame.canon.as_str())
        .collect()
}

/// True when a recorded covering import rebinds `lookup` in the base
/// module: a named import of the name, or a glob over the tied child,
/// written in the base module with exactly the moved item's own
/// visibility (`pub(in …)` normalized). Classification already proved
/// the import targets the tied child; only the module and the
/// per-item visibility re-check here, so a glob accepted for the
/// child's widest entry covers no narrower item, and a private import
/// never covers a `pub(super)` item (whose path outlives the module).
/// A rejected glob still records here, but every rejection also
/// violates, so a hit on one never greens the run.
fn nested_import_covers(
    named: &HashMap<(String, String, String), (Vec<EnvelopeFrame>, VisDetail)>,
    globs: &HashMap<(String, String), (Vec<EnvelopeFrame>, VisDetail)>,
    root: &str,
    stem: &str,
    lookup: &str,
    lookup_vis: &VisDetail,
    base_mods: &[&str],
) -> bool {
    let named_key = (root.to_owned(), stem.to_owned(), lookup.to_owned());
    if let Some((chain, vis)) = named.get(&named_key)
        && mod_canon_chain(chain) == base_mods
        && vis_equal_normalized(vis, lookup_vis)
    {
        return true;
    }
    let glob_key = (root.to_owned(), stem.to_owned());
    if let Some((chain, vis)) = globs.get(&glob_key)
        && mod_canon_chain(chain) == base_mods
        && vis_equal_normalized(vis, lookup_vis)
    {
        return true;
    }
    false
}

/// True when a base item enclosed in the declaration module stays in
/// (or under) the base scope: its bare uses of the moved name could
/// rebind through the prelude or a glob import, so the move needs a
/// same-module re-import. Staying twins and unmatched leftovers all
/// count; only fellow travelers that left for the same child resolve
/// alongside the moved item. Only the root's own items count:
/// envelope canons name no file, so another file's same-named module
/// must not veto the move.
fn nested_has_residuals(
    base_items: &[NormItem],
    base_twin: &[Option<usize>],
    match_kind: &[MatchKind],
    head_items: &[NormItem],
    root: &str,
    child: &str,
    canons: &[String],
) -> bool {
    let want: Vec<&str> = canons.iter().map(String::as_str).collect();
    base_items.iter().enumerate().any(|(index, item)| {
        if item.file != root {
            return false;
        }
        if let Some(head_index) = base_twin[index]
            && match_kind[head_index] == MatchKind::Recipe
            && head_items[head_index].file == child
        {
            return false;
        }
        let mods = mod_canon_chain(&item.chain);
        mods.len() >= want.len() && mods[..want.len()] == want[..]
    })
}

/// The covering-import lookup for a nested twin: trait members ride
/// their trait (the import names the trait, never the member), every
/// other gated kind looks up its own name and visibility. `None`
/// when a trait member has no trait frame to ride.
fn nested_lookup(base: &NormItem) -> Option<(String, VisDetail)> {
    match base.kind {
        ItemKind::TraitFn | ItemKind::TraitConst | ItemKind::TraitType | ItemKind::TraitMacro => {
            let frame = base
                .chain
                .iter()
                .rfind(|frame| frame.container == Container::Trait)?;
            Some((frame.name.clone(), frame.vis.clone()))
        }
        _ => Some((base.name.clone(), base.vis.clone())),
    }
}

/// A nested-allowlist refusal at the moved item.
fn nested_refusal(head: &NormItem, why: String) -> MoveError {
    refusal(
        &head.file,
        head.line,
        &format!("not provable as pure move: {why}"),
    )
}

/// True when a facade glob visibility exactly matches the requirement.
fn facade_vis_matches(actual: &VisDetail, required: &RequiredVis) -> bool {
    match (actual, required) {
        (VisDetail::Private, RequiredVis::Private) => true,
        (VisDetail::Crate, RequiredVis::Crate) => true,
        (VisDetail::Pub, RequiredVis::Pub) => true,
        (VisDetail::InPath(path), RequiredVis::InPath(expected)) => {
            normalize_in_path(path) == *expected
        }
        _ => false,
    }
}

/// The required visibility spelled for violation details.
fn required_vis_word(required: &RequiredVis) -> String {
    match required {
        RequiredVis::Private => "private".to_owned(),
        RequiredVis::Crate => "pub(crate)".to_owned(),
        RequiredVis::Pub => "pub".to_owned(),
        RequiredVis::InPath(path) => format!("pub(in {path})"),
    }
}

/// The narrowing/over-wide direction for airtight pairs, if any.
fn facade_direction(actual: &VisDetail, required: &RequiredVis) -> &'static str {
    let level = |detail: &VisDetail| match detail {
        VisDetail::Private => Some(0),
        VisDetail::Crate => Some(1),
        VisDetail::Pub => Some(2),
        _ => None,
    };
    let want = match required {
        RequiredVis::Private => 0,
        RequiredVis::Crate => 1,
        RequiredVis::Pub => 2,
        RequiredVis::InPath(_) => return "",
    };
    match level(actual) {
        Some(got) if got < want => " (narrows moved items)",
        Some(got) if got > want => " (over-wide for moved items)",
        _ => "",
    }
}

/// The import visibility an item requires in a named re-export: exact, so
/// the root path keeps its visibility. `pub(super)` and private items
/// need only a private import into root scope.
fn required_import_vis(item_vis: &VisDetail) -> VisDetail {
    match item_vis {
        VisDetail::Pub => VisDetail::Pub,
        VisDetail::Crate => VisDetail::Crate,
        VisDetail::InPath(path) => VisDetail::InPath(normalize_in_path(path)),
        VisDetail::Private | VisDetail::Super => VisDetail::Private,
    }
}

/// True when two visibilities match with `pub(in …)` normalized.
fn vis_equal_normalized(first: &VisDetail, second: &VisDetail) -> bool {
    match (first, second) {
        (VisDetail::InPath(one), VisDetail::InPath(two)) => {
            normalize_in_path(one) == normalize_in_path(two)
        }
        _ => first == second,
    }
}

/// Describe an item-plus-fields visibility transition for reports.
fn vis_transition_detail(base: &NormItem, head: &NormItem) -> String {
    let mut parts = Vec::new();
    if base.vis != head.vis {
        parts.push(format!(
            "{} -> {}",
            vis_word(&base.vis),
            vis_word(&head.vis)
        ));
    }
    for (index, (before, after)) in base.field_vis.iter().zip(&head.field_vis).enumerate() {
        if before != after {
            parts.push(format!(
                "field {index}: {} -> {}",
                vis_word(before),
                vis_word(after)
            ));
        }
    }
    if parts.is_empty() {
        parts.push("unchanged".to_owned());
    }
    parts.join("; ")
}

/// Display word for a visibility.
fn vis_word(vis: &VisDetail) -> String {
    match vis {
        VisDetail::Private => "private".to_owned(),
        VisDetail::Super => "pub(super)".to_owned(),
        VisDetail::Crate => "pub(crate)".to_owned(),
        VisDetail::InPath(path) => format!("pub(in {path})"),
        VisDetail::Pub => "pub".to_owned(),
    }
}

/// Classification of an added `use` line.
enum UseClass {
    /// `use super::*;` in a child.
    FacadeChild,
    /// `<vis> use self::<child>::*;` in a root.
    FacadeRoot {
        /// The child name.
        child: String,
    },
    /// `use super::{…};` in a root.
    HelperSuper {
        /// The imported names.
        names: Vec<String>,
    },
    /// `use self::<child>::<Name>;` in a root.
    HelperNamed {
        /// The child name.
        child: String,
        /// The imported name.
        name: String,
    },
    /// Anything else, with the reason.
    Other(String),
}

impl State<'_> {
    /// Classify an added `use` item from its display text.
    ///
    /// `file` is the head file holding it, `is_child` whether that file is
    /// a new split child, and `moved_super` maps each root to the
    /// `super::name` segments used by items that moved out of it. The
    /// allowlist is scoped to the recipe with exact cardinality and exact
    /// visibility: at most one facade line per child, one re-export per
    /// (root, child) at exactly the child's widest visibility, one
    /// `use super::{…}` line per root (every name proven used by a moved
    /// body), and one import per (root, child, name) at exactly the named
    /// item's visibility. Anything else is `UseChanged`; a child with no
    /// unique widest visibility refuses.
    fn classify_use(
        &mut self,
        head_item: &NormItem,
        is_child: bool,
        moved_super: &HashMap<String, HashSet<String>>,
    ) -> Result<UseClass, MoveError> {
        let ok = |class: UseClass| -> Result<UseClass, MoveError> { Ok(class) };
        let file = head_item.file.as_str();
        let parsed: Result<syn::ItemUse, _> = syn::parse_str(head_item.extra.as_str());
        let Ok(item) = parsed else {
            return ok(UseClass::Other("unparseable use".to_owned()));
        };
        if !item.attrs.is_empty() {
            return ok(UseClass::Other("attributed use".to_owned()));
        }
        let is_private = matches!(item.vis, syn::Visibility::Inherited);
        if is_child {
            // The only allowed child line is `use super::*;`, which parses
            // as `Path(super, Glob)`. R6 allows omitting it when unused,
            // so only duplicates fail.
            let facade = match &item.tree {
                syn::UseTree::Path(path) if path.ident == "super" => {
                    matches!(path.tree.as_ref(), syn::UseTree::Glob(_)) && is_private
                }
                _ => false,
            };
            if !facade {
                return ok(UseClass::Other("not the facade line".to_owned()));
            }
            if self.facade_child.insert(file.to_owned()) {
                return ok(UseClass::FacadeChild);
            }
            return ok(UseClass::Other(
                "duplicate facade line in the child".to_owned(),
            ));
        }
        // A root's added uses: facade re-exports and the two helper forms.
        match &item.tree {
            syn::UseTree::Path(path) if path.ident == "self" => match path.tree.as_ref() {
                syn::UseTree::Path(child) => match child.tree.as_ref() {
                    syn::UseTree::Glob(_) => {
                        let name = child.ident.to_string();
                        let Some(child_rel) = tied_child_rel(&self.children, file, &name).cloned()
                        else {
                            return ok(UseClass::Other("re-export of an unknown child".to_owned()));
                        };
                        let decl = self
                            .nested_chains
                            .get(&(file.to_owned(), child_rel.clone()))
                            .map(Vec::as_slice);
                        if !facade_use_targets_child(&head_item.chain, decl) {
                            return ok(UseClass::Other(
                                "re-export does not resolve to the tied child".to_owned(),
                            ));
                        }
                        let actual = crate::collect::vis_detail(&item.vis);
                        self.facade_seen.insert(
                            (file.to_owned(), name.clone()),
                            (head_item.chain.clone(), actual.clone()),
                        );
                        if !self.facade_root.insert((file.to_owned(), name.clone())) {
                            return ok(UseClass::Other("duplicate facade re-export".to_owned()));
                        }
                        let entries = coverage_entries(&self.head_items, &child_rel);
                        let required = required_facade_vis(&child_rel, &entries)?;
                        if facade_vis_matches(&actual, &required) {
                            ok(UseClass::FacadeRoot { child: name })
                        } else {
                            ok(UseClass::Other(format!(
                                "facade visibility {}, required {} for child {name}{}",
                                vis_word(&actual),
                                required_vis_word(&required),
                                facade_direction(&actual, &required),
                            )))
                        }
                    }
                    syn::UseTree::Name(named) => {
                        let name = child.ident.to_string();
                        let Some(child_rel) = tied_child_rel(&self.children, file, &name).cloned()
                        else {
                            return ok(UseClass::Other("import from an unknown child".to_owned()));
                        };
                        let decl = self
                            .nested_chains
                            .get(&(file.to_owned(), child_rel.clone()))
                            .map(Vec::as_slice);
                        if !facade_use_targets_child(&head_item.chain, decl) {
                            return ok(UseClass::Other(
                                "import does not resolve to the tied child".to_owned(),
                            ));
                        }
                        let imported = named.ident.to_string();
                        let found: Vec<&NormItem> = self
                            .head_items
                            .iter()
                            .filter(|item| item.file == child_rel && item.name == imported)
                            .collect();
                        if found.is_empty() {
                            return ok(UseClass::Other(format!(
                                "import of unknown name {imported} in child {name}"
                            )));
                        }
                        let actual = crate::collect::vis_detail(&item.vis);
                        let exact = found.iter().all(|item| {
                            vis_equal_normalized(&actual, &required_import_vis(&item.vis))
                        });
                        if !exact {
                            return ok(UseClass::Other(format!(
                                "helper import visibility {} does not match {imported} in child {name}",
                                vis_word(&actual),
                            )));
                        }
                        if !helper_import_visible(&found, file, &self.opts.head_graph) {
                            return Err(refusal(
                                file,
                                head_item.line,
                                &format!(
                                    "helper import of {imported} from child {name} is not visible in {file}"
                                ),
                            ));
                        }
                        if self
                            .helper_named
                            .insert(
                                (file.to_owned(), name.clone(), imported.clone()),
                                (head_item.chain.clone(), actual.clone()),
                            )
                            .is_none()
                        {
                            ok(UseClass::HelperNamed {
                                child: name,
                                name: imported,
                            })
                        } else {
                            ok(UseClass::Other("duplicate helper import".to_owned()))
                        }
                    }
                    _ => ok(UseClass::Other("unexpected use shape".to_owned())),
                },
                _ => ok(UseClass::Other("unexpected use shape".to_owned())),
            },
            syn::UseTree::Path(path) if path.ident == "super" => match path.tree.as_ref() {
                syn::UseTree::Group(group) if is_private => {
                    let mut names = Vec::new();
                    for member in &group.items {
                        match member {
                            syn::UseTree::Name(named) => names.push(named.ident.to_string()),
                            _ => {
                                return ok(UseClass::Other(
                                    "non-name member in super group".to_owned(),
                                ));
                            }
                        }
                    }
                    if names.is_empty() {
                        return ok(UseClass::Other("empty use group".to_owned()));
                    }
                    if !self.children.values().any(|root| root == file) {
                        return ok(UseClass::Other(
                            "helper import outside a split root".to_owned(),
                        ));
                    }
                    // A tests-out root is covered by the extraction
                    // grant, so its super-group imports must resolve
                    // in the parent module; an unresolvable one voids
                    // the grant instead of merely violating. An
                    // uncollected parent file voids the proof instead
                    // (its items are unknown): real runs fall back to
                    // the moved-bodies proof there.
                    if self
                        .testsout_pairs
                        .keys()
                        .any(|pair| pair.0.as_str() == file)
                        && let Some(scope) = parent_module_scope_known(
                            file,
                            &self.head_items,
                            &self.scope_items,
                            &self.scoped_rels(),
                            &self.opts.head_graph,
                        )
                        && let Some(unresolved) = names.iter().find(|name| !scope.contains(name))
                    {
                        return Err(refusal(
                            file,
                            head_item.line,
                            &format!(
                                "super import of {unresolved} in tests-out root {file}: no such item in the parent module"
                            ),
                        ));
                    }
                    if let Some(unproven) = names.iter().find(|name| {
                        !moved_super
                            .get(file)
                            .is_some_and(|proven| proven.contains(*name))
                    }) {
                        return ok(UseClass::Other(format!(
                            "helper name {unproven} unused by moved bodies"
                        )));
                    }
                    if self.helper_super.insert(file.to_owned()) {
                        ok(UseClass::HelperSuper { names })
                    } else {
                        ok(UseClass::Other(
                            "duplicate helper import in the root".to_owned(),
                        ))
                    }
                }
                _ => ok(UseClass::Other("not the helper form".to_owned())),
            },
            _ => ok(UseClass::Other("not a facade or helper use".to_owned())),
        }
    }
}

/// The exact R6 facade visibility a child requires: the widest visibility
/// of its coverable entries.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RequiredVis {
    /// Private or `pub(super)` content (or nothing): a private glob, or
    /// omission when rustc reports the line unused.
    Private,
    /// At least one `pub(crate)` entry, nothing wider.
    Crate,
    /// At least one `pub` entry.
    Pub,
    /// A single `pub(in …)` path (normalized), nothing wider.
    InPath(String),
}

/// One facade-coverable entry: a top-level path of a child.
struct CoverEntry {
    name: String,
    vis: VisDetail,
    line: usize,
}

/// True when an item is itself a top-level path: a chain-empty free item,
/// or a member of a top-level `extern` block (top-level paths despite
/// their frame).
fn is_coverable_item(item: &NormItem) -> bool {
    if item.chain.is_empty()
        && matches!(
            item.kind,
            ItemKind::Fn
                | ItemKind::Struct
                | ItemKind::Enum
                | ItemKind::Union
                | ItemKind::Const
                | ItemKind::Static
                | ItemKind::Type
                | ItemKind::Trait
                | ItemKind::TraitAlias
                | ItemKind::Mod
                | ItemKind::ExternCrate
        )
    {
        return true;
    }
    matches!(
        item.kind,
        ItemKind::ExternFn | ItemKind::ExternStatic | ItemKind::ExternType
    ) && item.chain.len() == 1
        && item
            .chain
            .first()
            .is_some_and(|frame| frame.container == Container::Extern)
}

/// Coverable entries of a child: coverable items plus top-level trait
/// headers (read from member chains, since non-empty traits have no item).
/// Methods, associated and trait members ride their type or trait and need
/// no coverage.
fn coverage_entries(head_items: &[NormItem], child: &str) -> Vec<CoverEntry> {
    let mut entries = Vec::new();
    for item in head_items.iter().filter(|item| item.file == child) {
        if is_coverable_item(item) {
            entries.push(CoverEntry {
                name: item.name.clone(),
                vis: item.vis.clone(),
                line: item.line,
            });
        } else if let Some(frame) = item.chain.last()
            && frame.container == Container::Trait
            && item.chain.len() == 1
        {
            // One entry per member: duplicates are harmless because the
            // widest computation is max-based, so no dedupe is kept.
            entries.push(CoverEntry {
                name: frame.name.clone(),
                vis: frame.vis.clone(),
                line: item.line,
            });
        }
    }
    entries
}

/// The exact required facade visibility for a child's entries, or a
/// refusal when no unique widest exists (mixed `pub(in …)` paths cannot
/// share one exact glob).
fn required_facade_vis(child: &str, entries: &[CoverEntry]) -> Result<RequiredVis, MoveError> {
    if entries.iter().any(|entry| entry.vis == VisDetail::Pub) {
        return Ok(RequiredVis::Pub);
    }
    if entries.iter().any(|entry| entry.vis == VisDetail::Crate) {
        return Ok(RequiredVis::Crate);
    }
    let mut paths: Vec<String> = Vec::new();
    for entry in entries {
        if let VisDetail::InPath(path) = &entry.vis {
            let normalized = normalize_in_path(path);
            if !paths.contains(&normalized) {
                paths.push(normalized);
            }
        }
    }
    if paths.len() > 1 {
        let line = entries
            .iter()
            .find(|entry| matches!(entry.vis, VisDetail::InPath(_)))
            .map(|entry| entry.line)
            .unwrap_or(0);
        return Err(MoveError::Unsupported {
            file: child.to_owned(),
            line,
            kind: format!(
                "cannot prove a unique facade visibility for child {child}: mixed pub(in …) items"
            ),
        });
    }
    if let Some(path) = paths.into_iter().next() {
        return Ok(RequiredVis::InPath(path));
    }
    Ok(RequiredVis::Private)
}

/// Refuse any `macro_rules!` definition shape at any depth in every
/// compared file (textual scope depends on order and identity, neither
/// of which is compared; expansions are never compared). Module
/// resolution refuses when the caller builds the module graphs, before
/// verification runs.
/// Refuse a head-side inline `#[path]` substitution no nested
/// declaration consumes: rustc accepts the inert form, but a
/// substitution that resolves nothing is either a bug or meaningless
/// module structure, so the head tree (which must compile as moved)
/// refuses it. Base-side inert attributes are matching context,
/// never a refusal.
fn check_head_unused_subst(opts: &VerifyOptions) -> Result<(), MoveError> {
    if let Some((file, line, name)) = opts.head_graph.unused_substitutions().first() {
        return Err(MoveError::Unsupported {
            file: file.clone(),
            line: *line,
            kind: format!(
                "`#[path]` on inline module `{name}` names no nested module load \
                 (substitution unused)"
            ),
        });
    }
    Ok(())
}

fn scan_compared_files(base: &[FileContent], head: &[FileContent]) -> Result<(), MoveError> {
    use crate::scan::macro_def_line;
    for file in base.iter().chain(head) {
        let stream: proc_macro2::TokenStream =
            file.text.parse().map_err(|error| MoveError::Parse {
                file: file.rel.clone(),
                message: format!("cannot lex for token scan: {error}"),
            })?;
        if let Some(line) = macro_def_line(&stream) {
            return Err(MoveError::Unsupported {
                file: file.rel.clone(),
                line,
                kind: "macro textual scope: macro_rules! definition shape (scope unprovable)"
                    .to_owned(),
            });
        }
    }
    Ok(())
}

/// Refuse a `use super::*;` shape in a recipe-involved split root: a
/// glob already present in the root makes the child's facade-shaped
/// line provenance-unprovable (it may be moved, not new). The child's
/// own facade line is deliberately out of scope: R6 mandates exactly
/// `use super::*;` as the child's new import, so refusing it would
/// block every legal recipe. The moved-facade pattern always carries
/// its base-root glob, so it refuses via the root side without any
/// provenance modeling; a child glob over a clean root is provably new
/// and stays under the facade-exactness rules. Tests-out-only roots
/// are exempt: their children have no facade and preserve the module
/// path, so a moved glob there is unaffected.
fn check_recipe_root_globs(
    base: &[FileContent],
    head: &[FileContent],
    children: &HashMap<String, String>,
    recipe_pairs: &HashSet<(String, String)>,
) -> Result<(), MoveError> {
    use crate::scan::super_glob_line;
    for file in base.iter().chain(head) {
        let is_recipe_root = children.values().any(|root| root == &file.rel)
            && recipe_pairs.iter().any(|(root, _)| root == &file.rel);
        if !is_recipe_root {
            continue;
        }
        let stream: proc_macro2::TokenStream =
            file.text.parse().map_err(|error| MoveError::Parse {
                file: file.rel.clone(),
                message: format!("cannot lex for token scan: {error}"),
            })?;
        if let Some(line) = super_glob_line(&stream) {
            return Err(MoveError::Unsupported {
                file: file.rel.clone(),
                line,
                kind: "use super::*; in a split root (facade provenance unprovable)".to_owned(),
            });
        }
    }
    Ok(())
}

/// Header canons that exist on the base side: norms of empty-container
/// entries plus every impl/extern/trait chain frame.
fn base_header_canons(base_items: &[NormItem]) -> HashSet<String> {
    let mut canons = HashSet::new();
    for item in base_items {
        if matches!(
            item.kind,
            ItemKind::Impl | ItemKind::Extern | ItemKind::Trait
        ) {
            canons.insert(item.norm.clone());
        }
        for frame in &item.chain {
            if matches!(
                frame.container,
                crate::collect::Container::Impl
                    | crate::collect::Container::Extern
                    | crate::collect::Container::Trait
            ) {
                canons.insert(frame.canon.clone());
            }
        }
    }
    canons
}

/// Truncate comment text for violation details.
fn abridge(text: &str) -> String {
    const LIMIT: usize = 120;
    if text.len() <= LIMIT {
        return text.to_owned();
    }
    let mut end = LIMIT;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

/// True for an SPDX identifier line in `//` or `//!` form.
fn is_spdx_id_line(line: &str) -> bool {
    line.starts_with("// SPDX-License-Identifier:")
        || line.starts_with("//! SPDX-License-Identifier:")
}

/// True for an SPDX copyright line in `//` or `//!` form.
fn is_spdx_copy_line(line: &str) -> bool {
    line.starts_with("// SPDX-FileCopyrightText:")
        || line.starts_with("//! SPDX-FileCopyrightText:")
}

/// True when the new file holds exactly one inner-attributes entry and it
/// is the header: the two SPDX lines (which are inner attributes in `//!`
/// form and comments in `//` form) plus the split-from line.
fn inner_matches_header(file: &Collected, spdx_id: &str, spdx_copy: &str, root: &str) -> bool {
    let probe = format!("{spdx_id}\n{spdx_copy}\n//! split-from: {root}\n");
    let expected = syn::parse_file(&probe)
        .map(|parsed| crate::collect::inner_attrs_canon(&parsed.attrs))
        .unwrap_or_default();
    let mut inners = file
        .items
        .iter()
        .filter(|item| item.kind == ItemKind::Inner);
    inners.next().is_some_and(|item| item.norm == expected) && inners.next().is_none()
}

/// The tied child of `root` with stem `name`, if exactly one exists.
fn intended_child(children: &HashMap<String, String>, root: &str, name: &str) -> Option<String> {
    let mut found = None;
    for (child, held) in children {
        if held == root && file_stem(child) == name {
            if found.is_some() {
                return None;
            }
            found = Some(child.clone());
        }
    }
    found
}

/// True when the base chain is the declaration chain (`canons`,
/// outermost first) followed by the head chain: the nested-move
/// correspondence. Lengths are pinned so canon joins cannot collide.
fn chain_strips_to(base: &[EnvelopeFrame], canons: &[String], head: &[EnvelopeFrame]) -> bool {
    base.len() == canons.len() + head.len()
        && base
            .iter()
            .zip(canons.iter())
            .all(|(frame, canon)| frame.container == Container::Mod && &frame.canon == canon)
        && chain_key(&base[canons.len()..]) == chain_key(head)
}

/// True when the base root holds an unchanged declaration at the same
/// nesting level.
fn base_has_decl(base_files: &[Collected], root: &str, decl: &ModDecl) -> bool {
    base_files
        .iter()
        .find(|file| file.rel == root)
        .is_some_and(|file| {
            file.mod_decls.iter().any(|held| {
                held.name == decl.name
                    && held.envelope == decl.envelope
                    && chain_key(&held.chain) == chain_key(&decl.chain)
            })
        })
}

/// The envelope of the base root's root-level inline module `name`, if it
/// holds one. A module with a root-level declaration of the same name is
/// not inline.
fn base_inline_envelope(base_files: &[Collected], root: &str, name: &str) -> Option<String> {
    let file = base_files.iter().find(|file| file.rel == root)?;
    let declared: HashSet<&str> = file
        .mod_decls
        .iter()
        .filter(|decl| decl.chain.is_empty())
        .map(|decl| decl.name.as_str())
        .collect();
    file.items.iter().find_map(|item| {
        if item.kind == ItemKind::Mod
            && item.name == name
            && item.chain.is_empty()
            && !declared.contains(item.name.as_str())
        {
            Some(item.norm.clone())
        } else {
            None
        }
    })
}

/// A declaration's resolved targets from the head module graph:
/// each candidate with its loadability, the joined base, and whether
/// the declaration carries `#[path]`.
struct ResolvedDecl {
    /// `(target, loadable)` per candidate: one for direct, plain and
    /// single-`cfg_attr` declarations, one per value otherwise.
    targets: Vec<(String, bool)>,
    /// The base directory the values joined onto.
    base: String,
    /// The declaration carries `#[path]` (direct or `cfg_attr`).
    is_path: bool,
}

/// Look up a declaration's resolved edge: `None` compares through the
/// generic matcher (unreached files never resolve; reached files
/// refuse their unresolvable shapes when the graph builds).
fn decl_targets(root: &str, decl: &ModDecl, graph: &ModuleGraph) -> Option<ResolvedDecl> {
    let edge = graph.edge(root, decl.line, &decl.name)?;
    if edge.targets.is_empty() {
        return None;
    }
    Some(ResolvedDecl {
        targets: edge
            .targets
            .iter()
            .map(|target| (target.target.clone(), target.loadable))
            .collect(),
        base: edge.base.clone(),
        is_path: edge.is_path,
    })
}

/// The recipe pairing target of a top-level plain declaration:
/// the stem-dir candidate, except `mod.rs` and `#[path]`-loaded
/// roots pair beside the file. Verbatim the old pairing rule.
fn pair_plain_target(root: &str, name: &str, head_loaded: &HashSet<String>) -> String {
    if is_mod_rs(root) || head_loaded.contains(root) {
        let dir = dirname(root);
        if dir.is_empty() {
            format!("{name}.rs")
        } else {
            format!("{dir}/{name}.rs")
        }
    } else {
        format!("{}{name}.rs", r3_child_dir(root))
    }
}

/// The validated target: the tied child when one candidate names it
/// (conditional declarations may carry several), else the first.
fn pick_decl_target(
    targets: &[(String, bool)],
    children: &HashMap<String, String>,
    root: &str,
) -> (String, bool) {
    for (target, loadable) in targets {
        if children.get(target).is_some_and(|tied| tied == root) {
            return (target.clone(), *loadable);
        }
    }
    targets.first().cloned().unwrap_or_default()
}

/// The intended-child-miss detail: an unloadable target reports
/// exactly like a missing one (rustc opens neither), naming the
/// tree file it fails to load.
fn miss_detail(target: &str, loadable: bool, intended: &str) -> String {
    if !loadable {
        if target == intended {
            return format!("declaration resolves to {target}, which has no file in the tree");
        }
        return format!(
            "declaration resolves to {target}, which has no file in the tree, \
             not the child {intended}"
        );
    }
    format!("declaration resolves to {target}, not the child {intended}")
}

/// A typed refusal for an unanalyzable declaration.
fn refusal(root: &str, line: usize, kind: &str) -> MoveError {
    MoveError::Unsupported {
        file: root.to_owned(),
        line,
        kind: kind.to_owned(),
    }
}

/// Textual scope of one file: names defined at its top level plus
/// names its top-level `use` items import. Glob imports contribute
/// nothing (their set is unprovable here); macro definitions live in
/// their own namespace and are excluded, as are `impl` and `extern`
/// blocks (neither introduces a type name an impl header could
/// satisfy its obligation with).
#[derive(Default)]
struct FileScope {
    defined: HashSet<String>,
    imported: HashSet<String>,
}

impl FileScope {
    fn contains(&self, name: &str) -> bool {
        self.defined.contains(name) || self.imported.contains(name)
    }
}

/// The strict textual scope of `file` over `items` plus scope-only
/// `extra` items: top-level definitions plus direct imports. Glob
/// imports contribute nothing (used where an extra name would
/// over-fire: the source side of an obligation, and parent-module
/// members).
fn file_scope_strict(items: &[NormItem], extra: &[NormItem], file: &str) -> FileScope {
    let mut scope = FileScope::default();
    for item in items.iter().chain(extra.iter()) {
        if item.file != file || !item.chain.is_empty() {
            continue;
        }
        match item.kind {
            ItemKind::Use => {
                if let Ok(parsed) = syn::parse_str::<syn::ItemUse>(&item.extra) {
                    import_idents(&parsed.tree, &mut scope.imported);
                }
            }
            ItemKind::Macro | ItemKind::Inner | ItemKind::Impl | ItemKind::Extern => {}
            _ => {
                if !item.name.is_empty() {
                    scope.defined.insert(item.name.clone());
                }
            }
        }
    }
    scope
}

/// True for exactly `use super::*;` (any visibility): the facade
/// glob that imports the parent module's scope.
fn is_super_glob(tree: &syn::UseTree) -> bool {
    match tree {
        syn::UseTree::Path(path) if path.ident == "super" => {
            matches!(path.tree.as_ref(), syn::UseTree::Glob(_))
        }
        _ => false,
    }
}

/// The textual scope of `file` over `items`, resolving a facade
/// `use super::*;` to the parent module's strict scope (one level:
/// glob chains past the parent stay unproven). Used where a missing
/// name would over-fire: the target side of an obligation.
fn file_scope_target(
    items: &[NormItem],
    extra: &[NormItem],
    file: &str,
    collected: &HashSet<String>,
    graph: &ModuleGraph,
) -> FileScope {
    let mut scope = file_scope_strict(items, extra, file);
    for item in items.iter().chain(extra.iter()) {
        if item.file != file || !item.chain.is_empty() || item.kind != ItemKind::Use {
            continue;
        }
        if let Ok(parsed) = syn::parse_str::<syn::ItemUse>(&item.extra)
            && is_super_glob(&parsed.tree)
        {
            // Uncollected holders void the glob: without the parent
            // file the import set is unknown (moved pairs always
            // compare the root, so obligation targets prove).
            if let Some(parent) = parent_module_scope_known(file, items, extra, collected, graph) {
                scope.defined.extend(parent.defined);
                scope.imported.extend(parent.imported);
            }
        }
    }
    scope
}

/// Idents one `use` tree binds (aliases count; globs bind nothing
/// provable).
fn import_idents(tree: &syn::UseTree, out: &mut HashSet<String>) {
    match tree {
        syn::UseTree::Name(named) => {
            out.insert(named.ident.to_string());
        }
        syn::UseTree::Rename(renamed) => {
            out.insert(renamed.rename.to_string());
        }
        syn::UseTree::Path(path) => import_idents(&path.tree, out),
        syn::UseTree::Group(group) => {
            for member in &group.items {
                import_idents(member, out);
            }
        }
        syn::UseTree::Glob(_) => {}
    }
}

/// True when a `use self::child::name` import can see its target
/// from the importing root: some top-level match that is public,
/// crate-visible, `pub(super)` (the child is direct, so its parent
/// is the importer), or restricted to a module containing the
/// importer. Nested matches never satisfy a top-level import, and
/// an unproven importer module proves no containment.
fn helper_import_visible(found: &[&NormItem], file: &str, graph: &ModuleGraph) -> bool {
    let importer = match graph.module_path(file) {
        ModulePathProof::Known(path) => Some(path),
        ModulePathProof::Unknown(_) => None,
    };
    found
        .iter()
        .filter(|item| item.chain.is_empty())
        .any(|item| match &item.vis {
            VisDetail::Pub | VisDetail::Crate | VisDetail::Super => true,
            VisDetail::Private => false,
            VisDetail::InPath(path) => importer.as_ref().is_some_and(|module| {
                let scope: Vec<&str> = path.split("::").map(str::trim).collect();
                module.len() >= scope.len()
                    && module
                        .iter()
                        .zip(scope.iter())
                        .all(|(have, want)| have == want)
            }),
        })
}

/// Union scope of the files holding the parent module of `file`,
/// or `None` when some holder is uncollected (an uncompared parent
/// file voids the proof: its items are unknown). A crate root or an
/// unproven module has no parent to import from (empty, complete).
fn parent_module_scope_known(
    file: &str,
    items: &[NormItem],
    extra: &[NormItem],
    collected: &HashSet<String>,
    graph: &ModuleGraph,
) -> Option<FileScope> {
    let mut scope = FileScope::default();
    let parent = match graph.module_path(file) {
        ModulePathProof::Known(path) if path.len() > 1 => path[..path.len() - 1].to_vec(),
        _ => return Some(scope),
    };
    let mut holders: HashSet<&str> = HashSet::new();
    for reached in graph.reached_files() {
        if matches!(graph.module_path(reached), ModulePathProof::Known(other) if other == parent) {
            holders.insert(reached.as_str());
        }
    }
    if holders.iter().any(|holder| !collected.contains(*holder)) {
        return None;
    }
    for holder in holders {
        let holder_scope = file_scope_strict(items, extra, holder);
        scope.defined.extend(holder_scope.defined);
        scope.imported.extend(holder_scope.imported);
    }
    Some(scope)
}

/// Directory of a repo-relative path (`""` for a top-level file).
pub(crate) fn dirname(rel: &str) -> String {
    rel.rsplit_once('/')
        .map(|(dir, _)| dir.to_owned())
        .unwrap_or_default()
}

/// File name of a repo-relative path.
fn file_name(rel: &str) -> &str {
    rel.rsplit('/').next().unwrap_or(rel)
}

/// File stem of a repo-relative `.rs` path.
pub(crate) fn file_stem(rel: &str) -> &str {
    file_name(rel).strip_suffix(".rs").unwrap_or(rel)
}

/// True for `<dir>/mod.rs` files, whose children sit beside them.
pub(crate) fn is_mod_rs(rel: &str) -> bool {
    file_name(rel) == "mod.rs"
}

/// True when the child sits directly in its root's child directory:
/// R3 children are flat, never nested deeper.
fn child_dir_ok(expected_dir: &str, child: &str) -> bool {
    let actual = dirname(child);
    let actual_slash = if actual.is_empty() {
        String::new()
    } else {
        format!("{actual}/")
    };
    actual_slash == expected_dir
}

/// The child directory of a root, with a trailing `/` unless empty.
pub(crate) fn r3_child_dir(root: &str) -> String {
    let dir = dirname(root);
    if is_mod_rs(root) {
        if dir.is_empty() {
            String::new()
        } else {
            format!("{dir}/")
        }
    } else {
        let stem = file_stem(root);
        if dir.is_empty() {
            format!("{stem}/")
        } else {
            format!("{dir}/{stem}/")
        }
    }
}

/// Lexically clean a joined path (`.` and `..` resolved, no filesystem
/// access), so `#[path]` values with parent segments still match.
pub(crate) fn clean_path(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for component in path.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The strip length pin is load-bearing, not hardening: without it
    /// `&base[canons.len()..]` slices past the end of a shorter base
    /// chain. A shallow base item against one declaration frame and a
    /// deeper head shell must refuse, never panic.
    #[test]
    fn chain_strips_to_rejects_short_base() {
        let frame = |name: &str| EnvelopeFrame {
            container: Container::Mod,
            name: name.to_owned(),
            canon: format!("mod {name}"),
            vis: VisDetail::Private,
        };
        let head = vec![frame("shallow")];
        assert!(!chain_strips_to(&[], &["m".to_owned()], &head));
        assert!(!chain_strips_to(
            &[frame("m"), frame("deep")],
            &["m".to_owned(), "x".to_owned(), "y".to_owned()],
            &head,
        ));
    }

    #[test]
    fn miss_detail_names_unloadable_targets() {
        assert_eq!(
            miss_detail("src/a.rs", true, "src/b.rs"),
            "declaration resolves to src/a.rs, not the child src/b.rs"
        );
        assert_eq!(
            miss_detail("src/a.rs", false, "src/a.rs"),
            "declaration resolves to src/a.rs, which has no file in the tree"
        );
        assert_eq!(
            miss_detail("src/a.rs", false, "src/b.rs"),
            "declaration resolves to src/a.rs, which has no file in the tree, \
             not the child src/b.rs"
        );
    }

    /// A facade use resolves to the tied child only from the declaring
    /// module: a top-level declaration needs a top-level use, a nested
    /// one the same inline-module path. Transparent frames never move
    /// the module, so only `Mod` frames compare (collected use chains
    /// are `Mod`-only; the mixed row pins the helper's contract).
    #[test]
    fn facade_use_targets_child_keys_the_module_path() {
        let frame = |container: Container, name: &str| EnvelopeFrame {
            container,
            name: name.to_owned(),
            canon: name.to_owned(),
            vis: VisDetail::Private,
        };
        let top: &[EnvelopeFrame] = &[];
        let in_m = [frame(Container::Mod, "m")];
        let in_other = [frame(Container::Mod, "other")];
        let mixed = [frame(Container::Mod, "m"), frame(Container::Impl, "Engine")];
        let decl_m = ["m".to_owned()];
        assert!(facade_use_targets_child(top, None));
        assert!(!facade_use_targets_child(&in_m, None));
        assert!(facade_use_targets_child(&in_m, Some(&decl_m)));
        assert!(!facade_use_targets_child(top, Some(&decl_m)));
        assert!(!facade_use_targets_child(&in_other, Some(&decl_m)));
        assert!(facade_use_targets_child(&mixed, Some(&decl_m)));
    }

    /// A graph fixture whose roots are exactly `roots` (empty files).
    fn proof_graph(roots: &[&str]) -> ModuleGraph {
        use crate::resolve::{GraphInput, build_graph};
        let sources: Vec<(String, String)> = roots
            .iter()
            .map(|root| ((*root).to_owned(), String::new()))
            .collect();
        let explicit: HashSet<String> = roots.iter().map(|root| (*root).to_owned()).collect();
        let none = HashSet::new();
        let extra: Vec<String> = Vec::new();
        build_graph(&GraphInput {
            sources: &sources,
            extra_paths: &extra,
            symlinks: &none,
            explicit_roots: &explicit,
            explicit_test_roots: &none,
            rev: "test",
        })
        .unwrap()
    }

    /// A module graph over real fixture sources with symlinked
    /// paths, so parent proofs run against loader records with
    /// unmappable targets.
    fn proof_tree_symlinked(roots: &[&str], files: &[(&str, &str)], links: &[&str]) -> ModuleGraph {
        use crate::resolve::{GraphInput, build_graph};
        let mut sources: Vec<(String, String)> = files
            .iter()
            .map(|(rel, text)| ((*rel).to_owned(), (*text).to_owned()))
            .collect();
        for root in roots {
            if !sources.iter().any(|(rel, _)| rel == root) {
                sources.push(((*root).to_owned(), String::new()));
            }
        }
        let explicit: HashSet<String> = roots.iter().map(|root| (*root).to_owned()).collect();
        let symlinks: HashSet<String> = links.iter().map(|link| (*link).to_owned()).collect();
        let none = HashSet::new();
        let extra: Vec<String> = Vec::new();
        build_graph(&GraphInput {
            sources: &sources,
            extra_paths: &extra,
            symlinks: &symlinks,
            explicit_roots: &explicit,
            explicit_test_roots: &none,
            rev: "test",
        })
        .unwrap()
    }

    /// A module graph over real fixture sources, so parent proofs run
    /// against loader records: explicit roots plus `(rel, text)` files
    /// (roots without a listed file get empty ones).
    fn proof_tree(roots: &[&str], files: &[(&str, &str)]) -> ModuleGraph {
        use crate::resolve::{GraphInput, build_graph};
        let mut sources: Vec<(String, String)> = files
            .iter()
            .map(|(rel, text)| ((*rel).to_owned(), (*text).to_owned()))
            .collect();
        for root in roots {
            if !sources.iter().any(|(rel, _)| rel == root) {
                sources.push(((*root).to_owned(), String::new()));
            }
        }
        let explicit: HashSet<String> = roots.iter().map(|root| (*root).to_owned()).collect();
        let none = HashSet::new();
        let extra: Vec<String> = Vec::new();
        build_graph(&GraphInput {
            sources: &sources,
            extra_paths: &extra,
            symlinks: &none,
            explicit_roots: &explicit,
            explicit_test_roots: &none,
            rev: "test",
        })
        .unwrap()
    }

    #[test]
    fn pick_decl_target_prefers_tied_child() {
        // Conditional declarations carry several targets; the one
        // naming the split child wins over source order.
        let targets = vec![("src/a.rs".to_owned(), true), ("src/b.rs".to_owned(), true)];
        let children: HashMap<String, String> = [("src/b.rs".to_owned(), "src/lib.rs".to_owned())]
            .into_iter()
            .collect();
        assert_eq!(
            pick_decl_target(&targets, &children, "src/lib.rs"),
            ("src/b.rs".to_owned(), true)
        );
    }

    #[test]
    fn pair_plain_target_beside_mod_rs_roots() {
        // `mod.rs` roots pair beside the file (their directory),
        // never under a stem; plain files pair under the stem.
        let empty = HashSet::new();
        assert_eq!(
            pair_plain_target("src/a/mod.rs", "child", &empty),
            "src/a/child.rs"
        );
        assert_eq!(
            pair_plain_target("src/parent.rs", "child", &empty),
            "src/parent/child.rs"
        );
    }

    #[test]
    fn decl_targets_skips_empty_edges() {
        // An edge without targets (dead code) is no declaration.
        use crate::resolve::{GraphInput, build_graph};
        let sources = vec![("src/dead.rs".to_owned(), "pub mod x;\n".to_owned())];
        let none = HashSet::new();
        let extra: Vec<String> = Vec::new();
        let graph = build_graph(&GraphInput {
            sources: &sources,
            extra_paths: &extra,
            symlinks: &none,
            explicit_roots: &none,
            explicit_test_roots: &none,
            rev: "test",
        })
        .unwrap();
        let decl = ModDecl {
            name: "x".to_owned(),
            chain: Vec::new(),
            line: 1,
            envelope: String::new(),
            envelope_bare: String::new(),
            vis_private: false,
            path_values: Vec::new(),
            has_other_attrs: false,
        };
        assert!(decl_targets("src/dead.rs", &decl, &graph).is_none());
    }

    #[test]
    fn parent_module_table() {
        let loaded: HashSet<String> = ["src/a.rs".to_owned()].into_iter().collect();
        let empty: HashSet<String> = HashSet::new();
        // (root, crate roots, tree files, loaded set, expected proof).
        // Every Known row runs against loader records; every Unknown
        // row names the unproven step. Filenames prove nothing.
        type Row<'a> = (
            &'a str,
            &'a [&'a str],
            &'a [(&'a str, &'a str)],
            &'a HashSet<String>,
            ParentProof,
        );
        let rows: &[Row<'_>] = &[
            (
                "src/a/b.rs",
                &["src/lib.rs"],
                &[
                    ("src/lib.rs", "mod a;\n"),
                    ("src/a.rs", "mod b;\n"),
                    ("src/a/b.rs", ""),
                ],
                &empty,
                ParentProof::Known("crate::a".to_owned()),
            ),
            (
                "src/b.rs",
                &["src/lib.rs"],
                &[("src/lib.rs", "mod b;\n"), ("src/b.rs", "")],
                &empty,
                ParentProof::Known("crate".to_owned()),
            ),
            (
                "src/a/mod.rs",
                &["src/lib.rs"],
                &[("src/lib.rs", "mod a;\n"), ("src/a/mod.rs", "")],
                &empty,
                ParentProof::Known("crate".to_owned()),
            ),
            (
                "src/a/b/mod.rs",
                &["src/lib.rs"],
                &[
                    ("src/lib.rs", "mod a;\n"),
                    ("src/a.rs", "mod b;\n"),
                    ("src/a/b/mod.rs", ""),
                ],
                &empty,
                ParentProof::Known("crate::a".to_owned()),
            ),
            (
                "src/lib.rs",
                &["src/lib.rs"],
                &[("src/lib.rs", "")],
                &empty,
                ParentProof::NoParent,
            ),
            // A filename alone proves nothing: an unrooted `lib.rs`
            // is unreached, not an ordinary module.
            (
                "src/lib.rs",
                &[],
                &[("src/lib.rs", "")],
                &empty,
                ParentProof::Unknown("src/lib.rs is not reached from any crate root".to_owned()),
            ),
            (
                "src/main.rs",
                &["src/main.rs"],
                &[("src/main.rs", "")],
                &empty,
                ParentProof::NoParent,
            ),
            (
                "tests/foo.rs",
                &["tests/foo.rs"],
                &[("tests/foo.rs", "")],
                &empty,
                ParentProof::NoParent,
            ),
            // A subdirectory crate root is still a root (graph roots,
            // never filename position).
            (
                "src/bin/sub/main.rs",
                &["src/bin/sub/main.rs"],
                &[("src/bin/sub/main.rs", "")],
                &empty,
                ParentProof::NoParent,
            ),
            (
                "benches/b.rs",
                &["benches/b.rs"],
                &[("benches/b.rs", "")],
                &empty,
                ParentProof::NoParent,
            ),
            (
                "src/a.rs",
                &[],
                &[("src/a.rs", "")],
                &loaded,
                ParentProof::Unknown("src/a.rs is #[path]-loaded".to_owned()),
            ),
            // An inline `#[path]` substitution anywhere on the reached
            // chain renames the directories, so the parent is
            // unprovable even though the module names stay exact.
            (
                "src/engine/parent.rs",
                &["src/lib.rs"],
                &[
                    (
                        "src/lib.rs",
                        "#[path = \"engine\"]\nmod renamed {\n    mod parent;\n}\n",
                    ),
                    ("src/engine/parent.rs", ""),
                ],
                &empty,
                ParentProof::Unknown(
                    "src/engine/parent.rs is reached through an inline `#[path]` substitution at src/lib.rs:3"
                        .to_owned(),
                ),
            ),
            // Substitution taints the whole subtree below it, not
            // just the directly substituted edge.
            (
                "src/engine/parent/child.rs",
                &["src/lib.rs"],
                &[
                    (
                        "src/lib.rs",
                        "#[path = \"engine\"]\nmod renamed {\n    mod parent;\n}\n",
                    ),
                    ("src/engine/parent.rs", "mod child;\n"),
                    ("src/engine/parent/child.rs", ""),
                ],
                &empty,
                ParentProof::Unknown(
                    "src/engine/parent.rs is reached through an inline `#[path]` substitution at src/lib.rs:3"
                        .to_owned(),
                ),
            ),
            // A conditional loader is unprovable without its cfg.
            (
                "src/c.rs",
                &["src/lib.rs"],
                &[
                    ("src/lib.rs", "#[cfg(unix)]\nmod c;\n"),
                    ("src/c.rs", ""),
                ],
                &empty,
                ParentProof::Unknown(
                    "src/c.rs is reached through a conditional declaration at src/lib.rs:2"
                        .to_owned(),
                ),
            ),
            // A `#[path]`-loaded file is unproven even when the
            // loaded set does not name it (provenance, not the set).
            (
                "src/loaded.rs",
                &["src/lib.rs"],
                &[
                    ("src/lib.rs", "#[path = \"loaded.rs\"]\nmod engine;\n"),
                    ("src/loaded.rs", ""),
                ],
                &empty,
                ParentProof::Unknown("src/loaded.rs is #[path]-loaded".to_owned()),
            ),
            // Loaded dirt propagates down the whole subtree.
            (
                "src/parent.rs",
                &["src/lib.rs"],
                &[
                    ("src/lib.rs", "#[path = \"loaded.rs\"]\nmod engine;\n"),
                    ("src/loaded.rs", "mod parent;\n"),
                    ("src/parent.rs", ""),
                ],
                &empty,
                ParentProof::Unknown("src/loaded.rs is #[path]-loaded".to_owned()),
            ),
            // Disagreeing loaders refuse: the file is two modules.
            (
                "src/a.rs",
                &["src/lib.rs"],
                &[
                    ("src/lib.rs", "mod a;\n#[path = \"a.rs\"]\nmod b;\n"),
                    ("src/a.rs", ""),
                ],
                &empty,
                ParentProof::Unknown(
                    "src/a.rs has loaders that disagree (crate::a vs crate::b)".to_owned(),
                ),
            ),
            // Agreeing loaders prove (a duplicate declaration is a
            // move-proof violation elsewhere, not an ambiguous name).
            (
                "src/a.rs",
                &["src/lib.rs"],
                &[("src/lib.rs", "mod a;\nmod a;\n"), ("src/a.rs", "")],
                &empty,
                ParentProof::Known("crate".to_owned()),
            ),
            // Raw identifiers unraw to module names.
            (
                "src/type/child.rs",
                &["src/lib.rs"],
                &[
                    ("src/lib.rs", "mod r#type;\n"),
                    ("src/type.rs", "mod child;\n"),
                    ("src/type/child.rs", ""),
                ],
                &empty,
                ParentProof::Known("crate::type".to_owned()),
            ),
            // Reachedness is required: a present but unloaded file
            // proves nothing.
            (
                "src/stray.rs",
                &["src/lib.rs"],
                &[("src/lib.rs", ""), ("src/stray.rs", "")],
                &empty,
                ParentProof::Unknown("src/stray.rs is not reached from any crate root".to_owned()),
            ),
        ];
        for (index, (root, roots, files, loaded, expected)) in rows.iter().enumerate() {
            let graph = proof_tree(roots, files);
            assert_eq!(
                &expected_parent_module(root, &[], &graph, loaded),
                expected,
                "row {index}: {root}"
            );
        }
    }

    #[test]
    fn parent_module_symlink_target_refuses() {
        // A reached file with no loader record (here: a symlink
        // target rustc could open but this model cannot map) has no
        // proven path: refusal, never a guess.
        let empty: HashSet<String> = HashSet::new();
        let graph = proof_tree_symlinked(
            &["src/lib.rs"],
            &[("src/lib.rs", "mod x;\n"), ("src/x.rs", "")],
            &["src/x.rs"],
        );
        assert_eq!(
            expected_parent_module("src/x.rs", &[], &graph, &empty),
            ParentProof::Unknown("src/x.rs is reached but no loader record explains it".to_owned())
        );
    }

    /// One chain frame for parent-proof tests.
    fn chain_frame(container: Container, name: &str) -> EnvelopeFrame {
        EnvelopeFrame {
            container,
            name: name.to_owned(),
            canon: String::new(),
            vis: VisDetail::Private,
        }
    }

    #[test]
    fn parent_module_chain_frames() {
        let empty: HashSet<String> = HashSet::new();
        let graph = proof_tree(
            &["src/lib.rs"],
            &[("src/lib.rs", "mod b;\n"), ("src/b.rs", "")],
        );
        // One inline module deeper proves the file's own module, not
        // the file's parent.
        assert_eq!(
            expected_parent_module(
                "src/b.rs",
                &[chain_frame(Container::Mod, "child")],
                &graph,
                &empty
            ),
            ParentProof::Known("crate::b".to_owned())
        );
        // `impl`, `extern` and `trait` frames do not move the module.
        assert_eq!(
            expected_parent_module(
                "src/b.rs",
                &[chain_frame(Container::Impl, "S")],
                &graph,
                &empty
            ),
            ParentProof::Known("crate".to_owned())
        );
        assert_eq!(
            expected_parent_module(
                "src/b.rs",
                &[
                    chain_frame(Container::Mod, "m"),
                    chain_frame(Container::Impl, "S"),
                    chain_frame(Container::Extern, "C"),
                    chain_frame(Container::Trait, "T"),
                    chain_frame(Container::Mod, "n"),
                ],
                &graph,
                &empty
            ),
            ParentProof::Known("crate::b::m".to_owned())
        );
        // A crate root with an inline module proves the root itself.
        let rooted = proof_tree(&["src/lib.rs"], &[("src/lib.rs", "")]);
        assert_eq!(
            expected_parent_module(
                "src/lib.rs",
                &[chain_frame(Container::Mod, "child")],
                &rooted,
                &empty
            ),
            ParentProof::Known("crate".to_owned())
        );
    }

    #[test]
    fn child_dir_table() {
        let rows: &[(&str, &str, bool)] = &[
            ("src/parent/", "src/parent/child.rs", true),
            ("src/parent/", "src/parent/nested/child.rs", false),
            ("src/parent/", "src/other.rs", false),
            ("tests/foo/", "tests/foo/child.rs", true),
            ("", "child.rs", true),
            ("", "a/child.rs", false),
        ];
        for (index, (expected, child, ok)) in rows.iter().enumerate() {
            assert_eq!(
                child_dir_ok(expected, child),
                *ok,
                "row {index}: {expected} vs {child}"
            );
        }
    }

    #[test]
    fn normalize_in_path_strips_whitespace() {
        assert_eq!(normalize_in_path("crate :: engine"), "crate::engine");
        assert_eq!(normalize_in_path("crate::engine"), "crate::engine");
    }

    #[test]
    fn inner_diff_names_first_difference() {
        let base = vec![(1, "a".to_owned()), (2, "b".to_owned())];
        // A changed entry reports the base side's line.
        assert_eq!(
            first_inner_diff(&base, &[(1, "a".to_owned()), (2, "DIFFERENT".to_owned())]),
            2
        );
        // A removed entry reports the base line past the shared prefix.
        assert_eq!(first_inner_diff(&base, &[(1, "a".to_owned())]), 2);
        // An added entry reports the head side's line.
        assert_eq!(
            first_inner_diff(
                &[(1, "a".to_owned())],
                &[(1, "a".to_owned()), (9, "b".to_owned())]
            ),
            9
        );
        // Identical lists have no difference; the fallback is line 1.
        assert_eq!(first_inner_diff(&base, &base), 1);
    }

    /// One visibility pair verdict.
    fn pair(
        before: VisDetail,
        after: VisDetail,
        root: &str,
        loaded: &HashSet<String>,
    ) -> VisVerdict {
        let graph = proof_graph(&[]);
        vis_pair(&before, &after, root, &[], 0, false, &graph, loaded)
    }

    /// [`pair`] against a real loader tree (`src/lib.rs` loads
    /// `engine`, which loads `parent`): the parent proof runs on
    /// provenance, with parent `crate::engine` for
    /// `src/engine/parent.rs`.
    fn pair_in(
        before: VisDetail,
        after: VisDetail,
        root: &str,
        loaded: &HashSet<String>,
    ) -> VisVerdict {
        let graph = proof_tree(
            &["src/lib.rs"],
            &[
                ("src/lib.rs", "mod engine;\n"),
                ("src/engine.rs", "mod parent;\n"),
                ("src/engine/parent.rs", ""),
            ],
        );
        vis_pair(&before, &after, root, &[], 0, false, &graph, loaded)
    }

    #[test]
    fn vis_pair_matrix() {
        let empty: HashSet<String> = HashSet::new();
        let loaded: HashSet<String> = ["src/engine/parent.rs".to_owned()].into_iter().collect();
        // Equal visibilities always pass.
        assert_eq!(
            pair(VisDetail::Private, VisDetail::Private, "src/a.rs", &empty),
            VisVerdict::Ok(Vec::new())
        );
        assert_eq!(
            pair(
                VisDetail::InPath("crate :: x".to_owned()),
                VisDetail::InPath("crate :: x".to_owned()),
                "src/a.rs",
                &empty
            ),
            VisVerdict::Ok(Vec::new())
        );
        // Private widens only to `pub(super)`.
        assert_eq!(
            pair(VisDetail::Private, VisDetail::Super, "src/a.rs", &empty),
            VisVerdict::Ok(Vec::new())
        );
        assert_eq!(
            pair(
                VisDetail::Private,
                VisDetail::InPath("crate".to_owned()),
                "src/a.rs",
                &empty
            ),
            VisVerdict::No
        );
        // `pub(super)` becomes exactly the parent path; the raw text is
        // recorded for the report.
        assert_eq!(
            pair_in(
                VisDetail::Super,
                VisDetail::InPath("crate :: engine".to_owned()),
                "src/engine/parent.rs",
                &empty
            ),
            VisVerdict::Ok(vec!["crate :: engine".to_owned()])
        );
        assert_eq!(
            pair_in(
                VisDetail::Super,
                VisDetail::InPath("crate::engine".to_owned()),
                "src/engine/parent.rs",
                &empty
            ),
            VisVerdict::Ok(vec!["crate::engine".to_owned()])
        );
        // A wider, narrower or foreign path is a breach.
        for target in ["crate", "crate::engine::parent", "crate::other"] {
            assert_eq!(
                pair_in(
                    VisDetail::Super,
                    VisDetail::InPath(target.to_owned()),
                    "src/engine/parent.rs",
                    &empty
                ),
                VisVerdict::No,
                "target {target}"
            );
        }
        assert_eq!(
            pair(
                VisDetail::Super,
                VisDetail::Pub,
                "src/engine/parent.rs",
                &empty
            ),
            VisVerdict::No
        );
        // A crate root has no parent: any target breaches (roothood
        // from the graph, never the filename).
        let rooted = proof_graph(&["src/lib.rs"]);
        assert_eq!(
            vis_pair(
                &VisDetail::Super,
                &VisDetail::InPath("crate".to_owned()),
                "src/lib.rs",
                &[],
                0,
                false,
                &rooted,
                &empty
            ),
            VisVerdict::No
        );
        // A `#[path]`-loaded root cannot be proven: refusal, not breach.
        assert!(matches!(
            pair(
                VisDetail::Super,
                VisDetail::InPath("crate :: engine".to_owned()),
                "src/engine/parent.rs",
                &loaded
            ),
            VisVerdict::Unprovable(_)
        ));
        assert!(matches!(
            pair(
                VisDetail::Super,
                VisDetail::InPath("crate".to_owned()),
                "benches/b.rs",
                &empty
            ),
            VisVerdict::Unprovable(_)
        ));
        // Changed `pub(in …)` paths and other pairs breach.
        assert_eq!(
            pair(
                VisDetail::InPath("crate :: a".to_owned()),
                VisDetail::InPath("crate :: b".to_owned()),
                "src/a.rs",
                &empty
            ),
            VisVerdict::No
        );
        assert_eq!(
            pair(VisDetail::Crate, VisDetail::Pub, "src/a.rs", &empty),
            VisVerdict::No
        );
    }

    /// R7 chain rule: private widens to `pub(super)` only when no
    /// inline module stands between the item and the file body. A
    /// private item in `mod inner` is scoped to `inner`, while
    /// `pub(super)` after a recipe move names the whole child module:
    /// accepting that transition would be a widening, not R7.
    /// Transparent containers (`impl`, `extern`, `trait`) keep the
    /// enclosing module scope, so the transition stays exact there.
    /// Declaration-chain strips are covered separately.
    #[test]
    fn vis_pair_nested_private_to_super_is_no() {
        let empty: HashSet<String> = HashSet::new();
        let graph = proof_graph(&[]);
        let frame = |container: Container, name: &str| EnvelopeFrame {
            container,
            name: name.to_owned(),
            canon: name.to_owned(),
            vis: VisDetail::Private,
        };
        let nested = [frame(Container::Mod, "inner")];
        let nested_method = [
            frame(Container::Mod, "inner"),
            frame(Container::Impl, "Engine"),
        ];
        // Top level and transparent containers re-express the same scope.
        for chain in [
            &[][..],
            &[frame(Container::Impl, "Engine")][..],
            &[frame(Container::Trait, "T")][..],
            &[frame(Container::Extern, "C")][..],
        ] {
            assert_eq!(
                vis_pair(
                    &VisDetail::Private,
                    &VisDetail::Super,
                    "src/a.rs",
                    chain,
                    0,
                    false,
                    &graph,
                    &empty
                ),
                VisVerdict::Ok(Vec::new()),
                "chain {chain:?}"
            );
        }
        // Any inline module in the chain is a widening.
        for chain in [&nested[..], &nested_method[..]] {
            assert_eq!(
                vis_pair(
                    &VisDetail::Private,
                    &VisDetail::Super,
                    "src/a.rs",
                    chain,
                    0,
                    false,
                    &graph,
                    &empty
                ),
                VisVerdict::No,
                "chain {chain:?}"
            );
        }
    }

    /// Declaration-chain stripping: leading nested-recipe frames name
    /// the child's own ancestry, so only a surviving inline module
    /// past the strip widens. A failed strip validation, or a strip
    /// past the chain end, refuses outright: fail-closed, never a
    /// raw-chain fallback.
    #[test]
    fn vis_pair_strip_covers_declaration_chain() {
        let empty: HashSet<String> = HashSet::new();
        let graph = proof_graph(&[]);
        let frame = |container: Container, name: &str| EnvelopeFrame {
            container,
            name: name.to_owned(),
            canon: name.to_owned(),
            vis: VisDetail::Private,
        };
        let check = |chain: &[EnvelopeFrame], strip: usize| {
            vis_pair(
                &VisDetail::Private,
                &VisDetail::Super,
                "src/a.rs",
                chain,
                strip,
                false,
                &graph,
                &empty,
            )
        };
        let depth1 = [frame(Container::Mod, "m")];
        let depth2 = [frame(Container::Mod, "a"), frame(Container::Mod, "b")];
        // Exact strips grant.
        assert_eq!(check(&depth1, 1), VisVerdict::Ok(Vec::new()));
        assert_eq!(check(&depth2, 2), VisVerdict::Ok(Vec::new()));
        // A transparent residual still grants.
        let method = [frame(Container::Mod, "m"), frame(Container::Impl, "Engine")];
        assert_eq!(check(&method, 1), VisVerdict::Ok(Vec::new()));
        // Any surviving inline module refuses.
        let residual = [frame(Container::Mod, "m"), frame(Container::Mod, "inner")];
        assert_eq!(check(&residual, 1), VisVerdict::No);
        assert_eq!(check(&depth2, 1), VisVerdict::No);
        // No strip is the raw-chain rule.
        assert_eq!(check(&depth1, 0), VisVerdict::No);
        // A strip past the chain end refuses: a validation failure,
        // never a raw-chain fallback.
        assert_eq!(check(&depth1, 5), VisVerdict::No);
        assert_eq!(check(&[], 1), VisVerdict::No);
        // A failed nested-strip validation refuses whatever the raw
        // residual holds: empty, transparent or modular.
        let refused = |chain: &[EnvelopeFrame]| {
            vis_pair(
                &VisDetail::Private,
                &VisDetail::Super,
                "src/a.rs",
                chain,
                0,
                true,
                &graph,
                &empty,
            )
        };
        assert_eq!(refused(&[]), VisVerdict::No);
        assert_eq!(refused(&[frame(Container::Impl, "Engine")]), VisVerdict::No);
        assert_eq!(refused(&[frame(Container::Extern, "C")]), VisVerdict::No);
        assert_eq!(refused(&depth1), VisVerdict::No);
    }

    /// The strip gate passes nested canons for recipe matches only:
    /// tests-out (and anything else) never strips, even against a
    /// pathological dual-table entry.
    #[test]
    fn strip_canons_gate_recipe_only() {
        let mut chains: HashMap<(String, String), Vec<String>> = HashMap::new();
        chains.insert(
            ("src/a.rs".to_owned(), "src/a/child.rs".to_owned()),
            vec!["m".to_owned()],
        );
        assert_eq!(
            strip_canons(MatchKind::Recipe, &chains, "src/a.rs", "src/a/child.rs"),
            Some(&["m".to_owned()][..])
        );
        assert_eq!(
            strip_canons(MatchKind::TestsOut, &chains, "src/a.rs", "src/a/child.rs"),
            None
        );
        assert_eq!(
            strip_canons(MatchKind::Same, &chains, "src/a.rs", "src/a/child.rs"),
            None
        );
        assert_eq!(
            strip_canons(MatchKind::Recipe, &chains, "src/a.rs", "src/a/other.rs"),
            None
        );
    }

    /// The nested allowlist compares enclosing module paths only:
    /// impl/extern/trait frames never affect module resolution.
    #[test]
    fn mod_canon_chain_projects_mod_frames() {
        let frame = |container: Container, canon: &str| EnvelopeFrame {
            container,
            name: "x".to_owned(),
            canon: canon.to_owned(),
            vis: VisDetail::Private,
        };
        assert!(mod_canon_chain(&[]).is_empty());
        assert_eq!(
            mod_canon_chain(&[
                frame(Container::Mod, "m"),
                frame(Container::Impl, "impl"),
                frame(Container::Mod, "inner"),
                frame(Container::Trait, "trait"),
            ]),
            vec!["m", "inner"]
        );
    }

    /// A covering import must be written in the base module with
    /// exactly the visibility the moved item requires; a wrong-module
    /// or over-wide import covers nothing.
    #[test]
    fn nested_import_covers_needs_same_module_exact_vis() {
        let frame = |canon: &str| EnvelopeFrame {
            container: Container::Mod,
            name: "m".to_owned(),
            canon: canon.to_owned(),
            vis: VisDetail::Private,
        };
        let m_chain = vec![frame("m")];
        let mut named: HashMap<(String, String, String), (Vec<EnvelopeFrame>, VisDetail)> =
            HashMap::new();
        named.insert(
            (
                "src/parent.rs".to_owned(),
                "child".to_owned(),
                "String".to_owned(),
            ),
            (m_chain.clone(), VisDetail::Private),
        );
        let globs: HashMap<(String, String), (Vec<EnvelopeFrame>, VisDetail)> = HashMap::new();
        // Same module, exact visibility: covered.
        assert!(nested_import_covers(
            &named,
            &globs,
            "src/parent.rs",
            "child",
            "String",
            &VisDetail::Private,
            &["m"],
        ));
        // The import sits at the root while the item came from `m`.
        assert!(!nested_import_covers(
            &named,
            &globs,
            "src/parent.rs",
            "child",
            "String",
            &VisDetail::Private,
            &[],
        ));
        // A narrower import does not cover a wider item.
        assert!(!nested_import_covers(
            &named,
            &globs,
            "src/parent.rs",
            "child",
            "String",
            &VisDetail::Pub,
            &["m"],
        ));
        // A private import never covers a `pub(super)` item, whose
        // path outlives the module.
        assert!(!nested_import_covers(
            &named,
            &globs,
            "src/parent.rs",
            "child",
            "String",
            &VisDetail::Super,
            &["m"],
        ));
        // Unknown names and other stems never hit.
        assert!(!nested_import_covers(
            &named,
            &globs,
            "src/parent.rs",
            "child",
            "Other",
            &VisDetail::Private,
            &["m"],
        ));
        assert!(!nested_import_covers(
            &named,
            &globs,
            "src/parent.rs",
            "sibling",
            "String",
            &VisDetail::Private,
            &["m"],
        ));
        // A glob accepted for the widest entry covers no narrower
        // item, but covers its exact visibility.
        let mut wide: HashMap<(String, String), (Vec<EnvelopeFrame>, VisDetail)> = HashMap::new();
        wide.insert(
            ("src/parent.rs".to_owned(), "child".to_owned()),
            (m_chain.clone(), VisDetail::Pub),
        );
        let empty_named: HashMap<(String, String, String), (Vec<EnvelopeFrame>, VisDetail)> =
            HashMap::new();
        assert!(!nested_import_covers(
            &empty_named,
            &wide,
            "src/parent.rs",
            "child",
            "String",
            &VisDetail::Private,
            &["m"],
        ));
        assert!(nested_import_covers(
            &empty_named,
            &wide,
            "src/parent.rs",
            "child",
            "String",
            &VisDetail::Pub,
            &["m"],
        ));
    }

    /// Residuals are base-scope items that stayed: staying twins and
    /// unmatched leftovers count, fellow travelers to the same child
    /// do not, and another file's same-named module never vetoes.
    #[test]
    fn nested_has_residuals_counts_stayers() {
        let frame = EnvelopeFrame {
            container: Container::Mod,
            name: "m".to_owned(),
            canon: "m".to_owned(),
            vis: VisDetail::Private,
        };
        let canons = vec!["m".to_owned()];
        let enclosed = |file: &str| {
            let mut item = vis_item(file, VisDetail::Private, Vec::new());
            item.chain = vec![frame.clone()];
            item
        };
        let head_at = |file: &str| vis_item(file, VisDetail::Private, Vec::new());
        // A staying twin is residual.
        assert!(nested_has_residuals(
            &[enclosed("src/parent.rs")],
            &[Some(0)],
            &[MatchKind::Same],
            &[head_at("src/parent.rs")],
            "src/parent.rs",
            "src/parent/child.rs",
            &canons,
        ));
        // An unmatched leftover is residual.
        assert!(nested_has_residuals(
            &[enclosed("src/parent.rs")],
            &[None],
            &[],
            &[],
            "src/parent.rs",
            "src/parent/child.rs",
            &canons,
        ));
        // A fellow traveler to the same child is not.
        assert!(!nested_has_residuals(
            &[enclosed("src/parent.rs")],
            &[Some(0)],
            &[MatchKind::Recipe],
            &[head_at("src/parent/child.rs")],
            "src/parent.rs",
            "src/parent/child.rs",
            &canons,
        ));
        // A traveler to another child stays residual.
        assert!(nested_has_residuals(
            &[enclosed("src/parent.rs")],
            &[Some(0)],
            &[MatchKind::Recipe],
            &[head_at("src/parent/sibling.rs")],
            "src/parent.rs",
            "src/parent/child.rs",
            &canons,
        ));
        // Another file's same-named module never vetoes.
        assert!(!nested_has_residuals(
            &[enclosed("src/other.rs")],
            &[None],
            &[],
            &[],
            "src/parent.rs",
            "src/parent/child.rs",
            &canons,
        ));
        // An empty module is quiet.
        assert!(!nested_has_residuals(
            &[],
            &[],
            &[],
            &[],
            "src/parent.rs",
            "src/parent/child.rs",
            &canons,
        ));
    }

    /// Trait members look up their trait's name and visibility;
    /// anything else looks up its own. A trait member without a trait
    /// frame looks up nothing.
    #[test]
    fn nested_lookup_rides_trait_frame() {
        let frame = |container: Container| EnvelopeFrame {
            container,
            name: "T".to_owned(),
            canon: "trait T".to_owned(),
            vis: VisDetail::Pub,
        };
        let mut member = vis_item("src/a.rs", VisDetail::Private, Vec::new());
        member.kind = ItemKind::TraitFn;
        member.name = "T::method".to_owned();
        member.chain = vec![frame(Container::Trait)];
        assert_eq!(
            nested_lookup(&member),
            Some(("T".to_owned(), VisDetail::Pub))
        );
        member.chain.clear();
        assert_eq!(nested_lookup(&member), None);
        let mut free = vis_item("src/a.rs", VisDetail::Crate, Vec::new());
        free.kind = ItemKind::Fn;
        free.name = "helper".to_owned();
        assert_eq!(
            nested_lookup(&free),
            Some(("helper".to_owned(), VisDetail::Crate))
        );
    }

    /// Nested refusals share one typed prefix with a specific reason.
    #[test]
    fn nested_refusal_names_site_and_reason() {
        let head = vis_item("src/parent/child.rs", VisDetail::Super, Vec::new());
        let error = nested_refusal(
            &head,
            "fn `helper` needs a same-module re-import".to_owned(),
        );
        assert_eq!(
            error.to_string(),
            "unsupported construct not provable as pure move: \
             fn `helper` needs a same-module re-import at src/parent/child.rs:1"
        );
    }

    /// `vis_transition` strips exactly the validated declaration
    /// chain: the canons must match the leading base frames and the
    /// residual must equal the head chain, else nothing strips.
    #[test]
    fn vis_transition_strips_nested_recipe_chain() {
        let empty: HashSet<String> = HashSet::new();
        let graph = proof_graph(&[]);
        let frame = |container: Container, name: &str| EnvelopeFrame {
            container,
            name: name.to_owned(),
            canon: name.to_owned(),
            vis: VisDetail::Private,
        };
        let item = |chain: Vec<EnvelopeFrame>| {
            let mut item = vis_item("src/a.rs", VisDetail::Private, Vec::new());
            item.chain = chain;
            item
        };
        let head = |chain: Vec<EnvelopeFrame>| {
            let mut item = vis_item("src/a/child.rs", VisDetail::Super, Vec::new());
            item.chain = chain;
            item
        };
        let decl = |names: &[&str]| {
            Some(
                names
                    .iter()
                    .map(|name| (*name).to_owned())
                    .collect::<Vec<_>>(),
            )
        };
        let run = |base: &NormItem, head: &NormItem, nested: Option<&[String]>| {
            vis_transition(base, head, &graph, &empty, nested)
        };
        let base = item(vec![frame(Container::Mod, "m")]);
        let moved = head(vec![]);
        // An exact nested correspondence strips and grants.
        let canons = decl(&["m"]);
        assert_eq!(
            run(&base, &moved, canons.as_deref()),
            VisVerdict::Ok(Vec::new())
        );
        // Without canons (plain recipe, tests-out) nothing strips.
        assert_eq!(run(&base, &moved, None), VisVerdict::No);
        // A canon mismatch strips nothing.
        let wrong = decl(&["other"]);
        assert_eq!(run(&base, &moved, wrong.as_deref()), VisVerdict::No);
        // A residual that does not equal the head chain strips nothing.
        let same = head(vec![frame(Container::Mod, "m")]);
        assert_eq!(run(&base, &same, canons.as_deref()), VisVerdict::No);
        // A stripped residual with an inline module refuses.
        let deep_base = item(vec![
            frame(Container::Mod, "m"),
            frame(Container::Mod, "inner"),
        ]);
        let deep_head = head(vec![frame(Container::Mod, "inner")]);
        assert_eq!(
            run(&deep_base, &deep_head, canons.as_deref()),
            VisVerdict::No
        );
        // Fields share the item's strip.
        let mut field_base = vis_item("src/a.rs", VisDetail::Private, vec![VisDetail::Private]);
        field_base.chain = vec![frame(Container::Mod, "m")];
        let field_head = vis_item("src/a/child.rs", VisDetail::Private, vec![VisDetail::Super]);
        assert_eq!(
            run(&field_base, &field_head, canons.as_deref()),
            VisVerdict::Ok(Vec::new())
        );
        // A nested entry whose strip fails refuses even with an empty
        // or transparent residual: the item never sat inside the
        // declaration ancestry.
        let top_base = item(vec![]);
        let top_head = head(vec![]);
        assert_eq!(run(&top_base, &top_head, canons.as_deref()), VisVerdict::No);
        let impl_base = item(vec![frame(Container::Impl, "Engine")]);
        let impl_head = head(vec![frame(Container::Impl, "Engine")]);
        assert_eq!(
            run(&impl_base, &impl_head, canons.as_deref()),
            VisVerdict::No
        );
        let extern_base = item(vec![frame(Container::Extern, "C")]);
        let extern_head = head(vec![frame(Container::Extern, "C")]);
        assert_eq!(
            run(&extern_base, &extern_head, canons.as_deref()),
            VisVerdict::No
        );
        // Fields share the item's failed validation.
        let bare_field_base = vis_item("src/a.rs", VisDetail::Private, vec![VisDetail::Private]);
        let bare_field_head =
            vis_item("src/a/child.rs", VisDetail::Private, vec![VisDetail::Super]);
        assert_eq!(
            run(&bare_field_base, &bare_field_head, canons.as_deref()),
            VisVerdict::No
        );
    }

    /// A minimal item carrying only visibility material.
    fn vis_item(file: &str, vis: VisDetail, field_vis: Vec<VisDetail>) -> NormItem {
        NormItem {
            kind: ItemKind::Fn,
            name: "f".to_owned(),
            norm: String::new(),
            bare: String::new(),
            vis,
            field_vis,
            chain: Vec::new(),
            file: file.to_owned(),
            line: 1,
            end_line: 1,
            attrs_cfg: Vec::new(),
            vis_text: String::new(),
            is_macro_def: false,
            is_test: false,
            pin: None,
            super_uses: Vec::new(),
            has_super_path: false,
            has_encoded_path: false,
            extra: String::new(),
            header_names: Vec::new(),
            has_variant_vis: false,
        }
    }

    #[test]
    fn vis_transition_folds_fields_and_breach_first() {
        let empty: HashSet<String> = HashSet::new();
        let loaded: HashSet<String> = ["src/engine/parent.rs".to_owned()].into_iter().collect();
        let graph = proof_graph(&[]);
        // A field widening to the exact parent path passes (proven
        // against a real loader tree).
        let tree = proof_tree(
            &["src/lib.rs"],
            &[
                ("src/lib.rs", "mod engine;\n"),
                ("src/engine.rs", "mod parent;\n"),
                ("src/engine/parent.rs", ""),
            ],
        );
        let base = vis_item(
            "src/engine/parent.rs",
            VisDetail::Pub,
            vec![VisDetail::Super],
        );
        let head = vis_item(
            "src/engine/parent/child.rs",
            VisDetail::Pub,
            vec![VisDetail::InPath("crate :: engine".to_owned())],
        );
        assert!(matches!(
            vis_transition(&base, &head, &tree, &empty, None),
            VisVerdict::Ok(_)
        ));
        // A definite breach beats an unprovable field: violation, not
        // refusal.
        let base = vis_item(
            "src/engine/parent.rs",
            VisDetail::Private,
            vec![VisDetail::Super],
        );
        let head = vis_item(
            "src/engine/parent/child.rs",
            VisDetail::Pub,
            vec![VisDetail::InPath("crate :: engine".to_owned())],
        );
        assert_eq!(
            vis_transition(&base, &head, &graph, &loaded, None),
            VisVerdict::No
        );
        // An unprovable field with no breach refuses.
        let base = vis_item(
            "src/engine/parent.rs",
            VisDetail::Private,
            vec![VisDetail::Super],
        );
        let head = vis_item(
            "src/engine/parent/child.rs",
            VisDetail::Super,
            vec![VisDetail::InPath("crate :: engine".to_owned())],
        );
        assert!(matches!(
            vis_transition(&base, &head, &graph, &loaded, None),
            VisVerdict::Unprovable(_)
        ));
        // A field-count change never matches.
        let base = vis_item("src/a.rs", VisDetail::Private, vec![]);
        let head = vis_item("src/a/child.rs", VisDetail::Super, vec![VisDetail::Private]);
        assert_eq!(
            vis_transition(&base, &head, &graph, &empty, None),
            VisVerdict::No
        );
    }

    use crate::collect::EnvelopeFrame;

    /// A minimal item with a fabricated chain for coverage tests.
    fn chained_item(kind: ItemKind, chain: Vec<Container>) -> NormItem {
        let mut item = vis_item("c.rs", VisDetail::Private, Vec::new());
        item.kind = kind;
        item.chain = chain
            .into_iter()
            .map(|container| EnvelopeFrame {
                container,
                name: "o".to_owned(),
                canon: String::new(),
                vis: VisDetail::Private,
            })
            .collect();
        item
    }

    #[test]
    fn helper_import_visibility_table() {
        let graph = proof_tree(
            &["src/lib.rs"],
            &[("src/lib.rs", "mod parent;\n"), ("src/parent.rs", "")],
        );
        let unreached = proof_graph(&[]);
        let named = |file: &str, vis: VisDetail, chain: Vec<Container>| {
            let mut item = vis_item(file, vis, Vec::new());
            item.name = "helper".to_owned();
            item.chain = chain
                .into_iter()
                .map(|container| chain_frame(container, "inner"))
                .collect();
            item
        };
        let visible = |items: &[NormItem], file: &str, graph: &ModuleGraph| {
            let found: Vec<&NormItem> = items.iter().collect();
            helper_import_visible(&found, file, graph)
        };
        let top_pub = named("src/parent/child.rs", VisDetail::Pub, vec![]);
        let top_private = named("src/parent/child.rs", VisDetail::Private, vec![]);
        let top_super = named("src/parent/child.rs", VisDetail::Super, vec![]);
        let top_crate = named("src/parent/child.rs", VisDetail::Crate, vec![]);
        let top_in_crate = named(
            "src/parent/child.rs",
            VisDetail::InPath("crate".to_owned()),
            vec![],
        );
        let top_in_parent = named(
            "src/parent/child.rs",
            VisDetail::InPath("crate :: parent".to_owned()),
            vec![],
        );
        let top_in_other = named(
            "src/parent/child.rs",
            VisDetail::InPath("crate :: other".to_owned()),
            vec![],
        );
        let nested_pub = named("src/parent/child.rs", VisDetail::Pub, vec![Container::Mod]);
        // Public, crate, super and containing-path helpers import;
        // private and outside-path ones do not.
        assert!(visible(&[top_pub], "src/parent.rs", &graph));
        assert!(!visible(&[top_private], "src/parent.rs", &graph));
        assert!(visible(&[top_super], "src/parent.rs", &graph));
        assert!(visible(&[top_crate], "src/parent.rs", &graph));
        assert!(visible(&[top_in_crate], "src/parent.rs", &graph));
        assert!(visible(&[top_in_parent], "src/parent.rs", &graph));
        assert!(!visible(&[top_in_other], "src/parent.rs", &graph));
        // A nested-only public match never satisfies a top-level
        // import, and an unproven importer module proves no
        // containment.
        assert!(!visible(&[nested_pub], "src/parent.rs", &graph));
        assert!(!visible(
            &[named(
                "src/parent/child.rs",
                VisDetail::InPath("crate".to_owned()),
                vec![]
            )],
            "src/nowhere.rs",
            &unreached
        ));
    }

    #[test]
    fn import_idents_bind_aliases_not_globs() {
        let bound = |text: &str| {
            let item: syn::ItemUse = syn::parse_str(text).unwrap();
            let mut out = HashSet::new();
            import_idents(&item.tree, &mut out);
            let mut sorted: Vec<String> = out.into_iter().collect();
            sorted.sort();
            sorted
        };
        assert_eq!(bound("use a::B;"), vec!["B".to_owned()]);
        assert_eq!(bound("use a::B as C;"), vec!["C".to_owned()]);
        assert_eq!(
            bound("use a::{B, C as D};"),
            vec!["B".to_owned(), "D".to_owned()]
        );
        assert_eq!(bound("use a::b::{C};"), vec!["C".to_owned()]);
        assert!(bound("use a::*;").is_empty());
        assert!(bound("use a::b::*;").is_empty());
    }

    #[test]
    fn parent_module_scope_table() {
        let graph = proof_tree(
            &["src/lib.rs"],
            &[("src/lib.rs", "mod parent;\n"), ("src/parent.rs", "")],
        );
        let mut upstream = vis_item("src/lib.rs", VisDetail::Pub, Vec::new());
        upstream.name = "upstream".to_owned();
        let items = [upstream];
        let extra: [NormItem; 0] = [];
        // A collected holder proves its items.
        let collected: HashSet<String> = ["src/lib.rs".to_owned()].into_iter().collect();
        let scope = parent_module_scope_known("src/parent.rs", &items, &extra, &collected, &graph)
            .expect("collected holder proves");
        assert!(scope.contains("upstream"));
        assert!(!scope.contains("ghost"));
        // An uncollected holder voids the proof instead of guessing.
        let none: HashSet<String> = HashSet::new();
        assert!(
            parent_module_scope_known("src/parent.rs", &items, &extra, &none, &graph).is_none()
        );
        // A crate root has no parent to import from (empty, complete).
        let root = parent_module_scope_known("src/lib.rs", &items, &extra, &none, &graph)
            .expect("crate root proves empty");
        assert!(!root.contains("upstream"));
    }

    #[test]
    fn coverable_item_table() {
        use Container::*;
        let rows: &[(ItemKind, Vec<Container>, bool)] = &[
            (ItemKind::Fn, vec![], true),
            (ItemKind::Mod, vec![], true),
            (ItemKind::Use, vec![], false),
            (ItemKind::Macro, vec![], false),
            (ItemKind::Method, vec![Impl], false),
            (ItemKind::Fn, vec![Mod], false),
            (ItemKind::Mod, vec![Mod], false),
            (ItemKind::ExternFn, vec![Extern], true),
            (ItemKind::ExternStatic, vec![Extern], true),
            (ItemKind::ExternType, vec![Extern], true),
            (ItemKind::ExternFn, vec![Mod, Extern], false),
            (ItemKind::ExternMacro, vec![Extern], false),
            (ItemKind::TraitFn, vec![Trait], false),
        ];
        for (index, (kind, chain, expected)) in rows.iter().enumerate() {
            assert_eq!(
                is_coverable_item(&chained_item(*kind, chain.clone())),
                *expected,
                "row {index}: {kind:?} {chain:?}"
            );
        }
    }

    #[test]
    fn facade_direction_table() {
        use VisDetail::*;
        let rows: &[(&VisDetail, &RequiredVis, &str)] = &[
            (&Private, &RequiredVis::Pub, " (narrows moved items)"),
            (&Private, &RequiredVis::Crate, " (narrows moved items)"),
            (&Crate, &RequiredVis::Pub, " (narrows moved items)"),
            (&Pub, &RequiredVis::Private, " (over-wide for moved items)"),
            (&Pub, &RequiredVis::Crate, " (over-wide for moved items)"),
            (
                &Crate,
                &RequiredVis::Private,
                " (over-wide for moved items)",
            ),
            (&Private, &RequiredVis::Private, ""),
            (&Crate, &RequiredVis::Crate, ""),
            (&Pub, &RequiredVis::Pub, ""),
            (&Super, &RequiredVis::Pub, ""),
            (&InPath("crate :: a".to_owned()), &RequiredVis::Pub, ""),
            (&Pub, &RequiredVis::InPath("crate::a".to_owned()), ""),
        ];
        for (index, (actual, required, expected)) in rows.iter().enumerate() {
            assert_eq!(facade_direction(actual, required), *expected, "row {index}");
        }
    }

    #[test]
    fn vis_equal_normalizes_in_paths() {
        use VisDetail::*;
        assert!(vis_equal_normalized(
            &InPath("crate :: engine".to_owned()),
            &InPath("crate::engine".to_owned()),
        ));
        assert!(!vis_equal_normalized(
            &InPath("crate :: a".to_owned()),
            &InPath("crate::b".to_owned()),
        ));
        assert!(vis_equal_normalized(&Crate, &Crate));
        assert!(!vis_equal_normalized(&Crate, &Pub));
    }

    #[test]
    fn two_pub_in_paths_still_violate() {
        // Exact-path validation admits only one path per root, so this arm
        // is unreachable through matching; it stays as defense-in-depth
        // and is pinned direct.
        let opts = VerifyOptions::default();
        let mut state = State::new(&opts, &[], &[], &[]);
        state.pub_in.insert(
            "r.rs".to_owned(),
            ["a".to_owned(), "b".to_owned()].into_iter().collect(),
        );
        state.check_pub_in_paths();
        assert_eq!(state.violations.len(), 1);
        assert_eq!(state.violations[0].kind, ViolationKind::VisibilityWidened);
        let mut state = State::new(&opts, &[], &[], &[]);
        state
            .pub_in
            .insert("r.rs".to_owned(), ["a".to_owned()].into_iter().collect());
        state.check_pub_in_paths();
        assert!(state.violations.is_empty());
    }
}
