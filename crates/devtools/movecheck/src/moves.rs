// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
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
use crate::collect::{ItemKind, ModDecl, NormItem, VisDetail, chain_key, collect_file, show_chain};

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
    /// Repo-relative paths that are `#[path]`-loaded at head (from the
    /// reverse `git grep`; decides the required declaration form).
    pub path_loaded: HashSet<String>,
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
    let mut state = State::new(opts, &base_files, &head_files);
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
    // Declarations in head roots: recipe, tests-out, or a violation.
    state.validate_decls(&base_files, &head_files)?;
    // Every child must be named by its root.
    state.check_children_named();
    let report = state.finish(&base_files, &head_files, &base_rels, &head_rels);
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
}

impl Collected {
    fn collect(rel: &str, text: &str) -> Result<Collected, MoveError> {
        let collected = collect_file(rel, text)?;
        Ok(Collected {
            rel: rel.to_owned(),
            items: collected.items,
            comments: collected.comments,
            mod_decls: collected.mod_decls,
        })
    }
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
    /// (root, child) recipe pairs.
    recipe_pairs: HashSet<(String, String)>,
    /// (root, child) tests-out pairs with the extracted envelope canon.
    testsout_pairs: HashMap<(String, String), String>,
    /// (root, child) pairs named by a head declaration.
    named_children: HashSet<(String, String)>,
    allowed: Vec<AllowedEntry>,
    violations: Vec<Violation>,
    /// Root -> `pub(in …)` paths introduced by widenings.
    pub_in: HashMap<String, HashSet<String>>,
}

impl<'o> State<'o> {
    fn new(
        opts: &'o VerifyOptions,
        base_files: &[Collected],
        head_files: &[Collected],
    ) -> State<'o> {
        let mut base_items = Vec::new();
        for file in base_files {
            base_items.extend(file.items.iter().cloned());
        }
        let mut head_items = Vec::new();
        for file in head_files {
            head_items.extend(file.items.iter().cloned());
        }
        let base_len = base_items.len();
        let head_len = head_items.len();
        State {
            opts,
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
            recipe_pairs: HashSet::new(),
            testsout_pairs: HashMap::new(),
            named_children: HashSet::new(),
            allowed: Vec::new(),
            violations: Vec::new(),
            pub_in: HashMap::new(),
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
        if !file.rel.starts_with(&expected_dir) {
            problems.push(format!("child outside its root's directory {expected_dir}"));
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
        let mut seen: HashSet<(String, String)> = HashSet::new();
        for file in head_files {
            if !base_rels.contains(file.rel.as_str()) {
                continue;
            }
            let decls = file.mod_decls.clone();
            for decl in &decls {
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
        seen: &mut HashSet<(String, String)>,
    ) -> Result<(), MoveError> {
        // An unchanged declaration compares through the generic matcher.
        if base_has_decl(base_files, root, decl) {
            return Ok(());
        }
        // A second new declaration of one name never compiles (E0259).
        if !seen.insert((root.to_owned(), decl.name.clone())) {
            self.violate(
                ViolationKind::ModChanged,
                format!("mod {} @ {root}:{}", decl.name, decl.line),
                "duplicate declaration".to_owned(),
            );
            let _ = self.consume_head_decl(root, &decl.name);
            return Ok(());
        }
        let target = decl_target(root, decl, &self.opts.path_loaded)?;
        let head_rels: HashSet<&str> = head_files.iter().map(|file| file.rel.as_str()).collect();
        if !head_rels.contains(target.as_str()) || !self.new_files.contains(&target) {
            // Intended-child miss: the root ties a child of this stem, but
            // the declaration resolves elsewhere (the plain-`mod`-in-a-
            // `#[path]`-loaded-root trap, or a mistyped `#[path]`). That is
            // the wrong form, not a lone declaration.
            if let Some(intended) = intended_child(&self.children, root, &decl.name) {
                self.violate(
                    ViolationKind::WrongDeclForm,
                    format!("mod {} @ {root}:{}", decl.name, decl.line),
                    format!("declaration resolves to {target}, not the child {intended}"),
                );
                let _ = self.consume_head_decl(root, &decl.name);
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
            let _ = self.consume_head_decl(root, &decl.name);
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
            let _ = self.consume_head_decl(root, &decl.name);
            return Ok(());
        }
        // Tests-out shape: the base root holds an inline module of this
        // name. The declaration's `#[path]` (if any) is invisible to the
        // envelope comparison: the inline form cannot carry one.
        if let Some(inline) = base_inline_envelope(base_files, root, &decl.name) {
            if inline == decl.envelope_bare {
                self.validate_testsout_form(root, decl, &target);
            } else {
                self.violate(
                    ViolationKind::ModChanged,
                    format!("mod {} @ {root}:{}", decl.name, decl.line),
                    "extracted declaration envelope differs from the inline module".to_owned(),
                );
                let _ = self.consume_head_decl(root, &decl.name);
            }
            return Ok(());
        }
        self.validate_recipe_decl(root, decl, &target);
        Ok(())
    }

    /// Form check for a tests-out declaration: `#[path]` exactly when the
    /// root is a test root or `#[path]`-loaded. The attributes and
    /// visibility already match by envelope equality.
    fn validate_testsout_form(&mut self, root: &str, decl: &ModDecl, target: &str) {
        let site = format!("mod {} @ {root}:{}", decl.name, decl.line);
        let (expected, form) = decl_form_ok(root, decl, target, &self.opts.path_loaded);
        if !form {
            self.violate(
                ViolationKind::WrongDeclForm,
                site,
                format!("expected {expected}"),
            );
            let _ = self.consume_head_decl(root, &decl.name);
            return;
        }
        let twin = self.consume_head_decl(root, &decl.name);
        let Some(twin) = twin else {
            // Cannot happen: every declaration record has its item. Fail
            // closed without recording a pair the matcher would trust.
            return;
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
    }

    /// Checks for a recipe declaration: private, no attribute except an
    /// R4 `#[path]`, and the R4 form for its root.
    fn validate_recipe_decl(&mut self, root: &str, decl: &ModDecl, target: &str) {
        let site = format!("mod {} @ {root}:{}", decl.name, decl.line);
        if !decl.vis_private {
            self.violate(
                ViolationKind::ModChanged,
                site,
                "recipe declaration is not private".to_owned(),
            );
            let _ = self.consume_head_decl(root, &decl.name);
            return;
        }
        if decl.has_other_attrs {
            self.violate(
                ViolationKind::ModChanged,
                site,
                "recipe declaration carries an attribute other than #[path]".to_owned(),
            );
            let _ = self.consume_head_decl(root, &decl.name);
            return;
        }
        let (expected, form) = decl_form_ok(root, decl, target, &self.opts.path_loaded);
        if form {
            self.recipe_pairs
                .insert((root.to_owned(), target.to_owned()));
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
        let _ = self.consume_head_decl(root, &decl.name);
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

    /// Consume the head declaration item for (`root`, `name`), returning
    /// its index when present.
    fn consume_head_decl(&mut self, root: &str, name: &str) -> Option<usize> {
        for (index, item) in self.head_items.iter().enumerate() {
            if !self.head_consumed[index]
                && item.file == root
                && item.kind == ItemKind::Mod
                && item.name == name
            {
                self.head_consumed[index] = true;
                return Some(index);
            }
        }
        None
    }

    /// Consume the base inline twin and record the tests-out mapping to
    /// the already-consumed head declaration `twin`.
    fn consume_base_inline(&mut self, root: &str, name: &str, twin: usize) {
        for (index, item) in self.base_items.iter().enumerate() {
            if !self.base_consumed[index]
                && item.file == root
                && item.kind == ItemKind::Mod
                && item.name == name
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
    /// envelope chain, a recipe child with the same chain, or a tests-out
    /// extraction (the base chain minus the extracted module, whose
    /// envelope equals the declaration's).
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

    /// Pick the first corresponding candidate, preferring same-file pairs.
    /// Only same positions qualify when `same_only`, only moves otherwise.
    fn pick_candidate(
        &self,
        candidates: &[usize],
        head_item: &NormItem,
        same_only: bool,
    ) -> Option<usize> {
        let accept = |base_index: usize| {
            let base_item = &self.base_items[base_index];
            !self.base_matched[base_index]
                && self.corresponds(base_item, head_item).is_some_and(|kind| {
                    self.may_match(base_item, kind) && (kind == MatchKind::Same) == same_only
                })
        };
        candidates
            .iter()
            .position(|base_index| {
                self.base_items[*base_index].file == head_item.file && accept(*base_index)
            })
            .or_else(|| candidates.iter().position(|base_index| accept(*base_index)))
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
    /// like stage 1; correspondence still decides.
    fn match_visibility(&mut self) {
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
                if let Some(paths) = vis_transition_ok(base_item, &head_item) {
                    found = Some((position, *base_index, paths));
                    break;
                }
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
    }

    /// Stage 3: classify every unmatched base item into its typed
    /// violation, pairing with an unmatched head twin of the same kind
    /// and name when one exists.
    fn classify(&mut self) {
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
        self.classify_head_leftovers();
        self.check_child_uses();
        self.check_pub_in_paths();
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
            if moved && let Some(reason) = base_item.pin {
                self.violate(
                    ViolationKind::PinnedMoved,
                    site,
                    format!("pinned item ({}) changed files", reason.word()),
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
    fn classify_head_leftovers(&mut self) {
        let base_headers = base_header_canons(&self.base_items);
        for head_index in 0..self.head_items.len() {
            if self.head_consumed[head_index] || self.head_matched[head_index] {
                continue;
            }
            let head_item = self.head_items[head_index].clone();
            match head_item.kind {
                ItemKind::Use => self.classify_new_use(&head_item),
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
    }

    /// Classify one added `use`: facade and helper forms are allowed,
    /// everything else is `UseChanged`.
    fn classify_new_use(&mut self, head_item: &NormItem) {
        let site = format!("use @ {}:{}", head_item.file, head_item.line);
        let detail = format!("`{}`", head_item.extra);
        let is_child = self.children.contains_key(&head_item.file);
        match classify_use(&head_item.extra, &head_item.file, is_child, &self.children) {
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
    }

    /// Every `use` in a child must be exactly the facade line, even when
    /// it matched a base twin (unmatched ones are already classified).
    fn check_child_uses(&mut self) {
        for head_index in 0..self.head_items.len() {
            if self.head_consumed[head_index] || !self.head_matched[head_index] {
                continue;
            }
            let head_item = self.head_items[head_index].clone();
            if head_item.kind != ItemKind::Use || !self.children.contains_key(&head_item.file) {
                continue;
            }
            if !matches!(
                classify_use(&head_item.extra, &head_item.file, true, &self.children),
                UseClass::FacadeChild
            ) {
                self.violate(
                    ViolationKind::UseChanged,
                    format!("use @ {}:{}", head_item.file, head_item.line),
                    format!("non-facade use `{}` in a child", head_item.extra),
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
    ) -> MoveReport {
        self.match_exact();
        self.match_visibility();
        self.classify();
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
        MoveReport {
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
        }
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

/// Check one R7 visibility transition, collecting introduced `pub(in …)`
/// paths. Equal visibilities always pass; only private-to-`pub(super)`
/// and `pub(super)`-to-`pub(in …)` widen.
fn vis_transition_ok(base: &NormItem, head: &NormItem) -> Option<Vec<String>> {
    let mut paths = Vec::new();
    if !vis_pair_ok(&base.vis, &head.vis, &mut paths) {
        return None;
    }
    if base.field_vis.len() != head.field_vis.len() {
        return None;
    }
    for (before, after) in base.field_vis.iter().zip(&head.field_vis) {
        if !vis_pair_ok(before, after, &mut paths) {
            return None;
        }
    }
    Some(paths)
}

/// Check one visibility pair: equal, private-to-`pub(super)`, or
/// `pub(super)`-to-`pub(in …)`.
fn vis_pair_ok(before: &VisDetail, after: &VisDetail, paths: &mut Vec<String>) -> bool {
    if before == after {
        return true;
    }
    match (before, after) {
        (VisDetail::Private, VisDetail::Super) => true,
        (VisDetail::Super, VisDetail::InPath(path)) => {
            paths.push(path.clone());
            true
        }
        _ => false,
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

/// Classify an added `use` item from its display text.
///
/// `file` is the head file holding it, `is_child` whether that file is a
/// new split child, and `children` maps every child to its root.
fn classify_use(
    text: &str,
    file: &str,
    is_child: bool,
    children: &HashMap<String, String>,
) -> UseClass {
    let parsed: Result<syn::ItemUse, _> = syn::parse_str(text);
    let Ok(item) = parsed else {
        return UseClass::Other("unparseable use".to_owned());
    };
    if !item.attrs.is_empty() {
        return UseClass::Other("attributed use".to_owned());
    }
    let is_private = matches!(item.vis, syn::Visibility::Inherited);
    if is_child {
        // The only allowed child line is `use super::*;`, which parses
        // as `Path(super, Glob)`.
        return match &item.tree {
            syn::UseTree::Path(path) if path.ident == "super" => match path.tree.as_ref() {
                syn::UseTree::Glob(_) if is_private => UseClass::FacadeChild,
                _ => UseClass::Other("not the facade line".to_owned()),
            },
            _ => UseClass::Other("not the facade line".to_owned()),
        };
    }
    // A root's added uses: facade re-exports and the two helper forms.
    match &item.tree {
        syn::UseTree::Path(path) if path.ident == "self" => match path.tree.as_ref() {
            syn::UseTree::Path(child) => match child.tree.as_ref() {
                syn::UseTree::Glob(_) => {
                    let name = child.ident.to_string();
                    if child_of(children, file, &name) {
                        UseClass::FacadeRoot { child: name }
                    } else {
                        UseClass::Other("re-export of an unknown child".to_owned())
                    }
                }
                syn::UseTree::Name(named) if is_private => {
                    let name = child.ident.to_string();
                    if child_of(children, file, &name) {
                        UseClass::HelperNamed {
                            child: name,
                            name: named.ident.to_string(),
                        }
                    } else {
                        UseClass::Other("import from an unknown child".to_owned())
                    }
                }
                _ => UseClass::Other("unexpected use shape".to_owned()),
            },
            _ => UseClass::Other("unexpected use shape".to_owned()),
        },
        syn::UseTree::Path(path) if path.ident == "super" => match path.tree.as_ref() {
            syn::UseTree::Group(group) if is_private => {
                let mut names = Vec::new();
                for member in &group.items {
                    match member {
                        syn::UseTree::Name(named) => names.push(named.ident.to_string()),
                        _ => {
                            return UseClass::Other("non-name member in super group".to_owned());
                        }
                    }
                }
                if names.is_empty() {
                    UseClass::Other("empty use group".to_owned())
                } else {
                    UseClass::HelperSuper { names }
                }
            }
            _ => UseClass::Other("not the helper form".to_owned()),
        },
        _ => UseClass::Other("not a facade or helper use".to_owned()),
    }
}

/// True when `name` is a child of root `file`.
fn child_of(children: &HashMap<String, String>, file: &str, name: &str) -> bool {
    children
        .iter()
        .any(|(child, root)| root == file && file_stem(child) == name)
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

/// True when the base root holds an unchanged declaration.
fn base_has_decl(base_files: &[Collected], root: &str, decl: &ModDecl) -> bool {
    base_files
        .iter()
        .find(|file| file.rel == root)
        .is_some_and(|file| {
            file.mod_decls
                .iter()
                .any(|held| held.name == decl.name && held.envelope == decl.envelope)
        })
}

/// The envelope of the base root's inline module `name`, if it holds one.
/// A module with a declaration of the same name is not inline.
fn base_inline_envelope(base_files: &[Collected], root: &str, name: &str) -> Option<String> {
    let file = base_files.iter().find(|file| file.rel == root)?;
    let declared: HashSet<&str> = file
        .mod_decls
        .iter()
        .map(|decl| decl.name.as_str())
        .collect();
    file.items.iter().find_map(|item| {
        if item.kind == ItemKind::Mod && item.name == name && !declared.contains(item.name.as_str())
        {
            Some(item.norm.clone())
        } else {
            None
        }
    })
}

/// The file a declaration names: the `#[path]` value against the root's
/// directory, or the plain position (beside a `mod.rs` or `#[path]`-loaded
/// root, else under the root's stem directory). Malformed or duplicated
/// `#[path]` values refuse: the target cannot be verified.
fn decl_target(
    root: &str,
    decl: &ModDecl,
    path_loaded: &HashSet<String>,
) -> Result<String, MoveError> {
    if decl.path_values.len() > 1 {
        return Err(refusal(root, decl.line, "duplicated #[path]"));
    }
    if let Some(value) = decl.path_values.first() {
        return match value {
            Ok(path) => Ok(clean_path(&join_dir(&dirname(root), path))),
            Err(reason) => Err(refusal(
                root,
                decl.line,
                &format!("malformed #[path] ({reason})"),
            )),
        };
    }
    let dir = dirname(root);
    if is_mod_rs(root) || path_loaded.contains(root) {
        Ok(join_dir(&dir, &format!("{}.rs", decl.name)))
    } else {
        Ok(format!("{}{}.rs", r3_child_dir(root), decl.name))
    }
}

/// Check a validated declaration's R4 form: `#[path]` exactly when the
/// root is a test root or `#[path]`-loaded, and the declaration name must
/// match the target stem. Returns the expected form and whether it holds.
fn decl_form_ok(
    root: &str,
    decl: &ModDecl,
    target: &str,
    path_loaded: &HashSet<String>,
) -> (String, bool) {
    let dir = dirname(root);
    let prefix = if dir.is_empty() {
        String::new()
    } else {
        format!("{dir}/")
    };
    let relative = target.strip_prefix(prefix.as_str()).unwrap_or(target);
    let needs_path = is_tests_root(root) || path_loaded.contains(root);
    let expected = if needs_path {
        format!("#[path = \"{relative}\"] mod {};", decl.name)
    } else {
        format!("mod {};", decl.name)
    };
    let form_ok = if needs_path {
        decl.path_values.len() == 1
    } else {
        decl.path_values.is_empty()
    };
    let name_ok = file_stem(target) == decl.name;
    (expected, form_ok && name_ok)
}

/// A typed refusal for an unanalyzable declaration.
fn refusal(root: &str, line: usize, kind: &str) -> MoveError {
    MoveError::Unsupported {
        file: root.to_owned(),
        line,
        kind: kind.to_owned(),
    }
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

/// True for integration-test crate roots: files directly under a `tests`
/// directory at the repository or package root.
pub(crate) fn is_tests_root(rel: &str) -> bool {
    let dir = dirname(rel);
    dir == "tests"
        || dir.starts_with("crates/") && dir.ends_with("/tests") && dir.split('/').count() == 3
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

/// Join a directory and a file name.
fn join_dir(dir: &str, file: &str) -> String {
    if dir.is_empty() {
        file.to_owned()
    } else {
        format!("{dir}/{file}")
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
