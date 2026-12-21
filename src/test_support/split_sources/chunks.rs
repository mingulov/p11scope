//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/test_support/split_sources.rs

use super::*;

/// One file's contribution to a split-aware read: the repo-relative
/// file plus its text (full or production-stripped). Chunks of one
/// read come in declaration order (see
/// `declaration_order_files_at`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Chunk {
    pub(crate) file: String,
    pub(crate) text: String,
}

impl Chunk {
    /// `(1-based line, text)` per line of this chunk. Lines address
    /// the chunk text: for unstripped chunks these are the file's
    /// physical lines; stripped production chunks removed lines, so
    /// their numbers are chunk-relative by construction.
    pub(crate) fn lines(&self) -> impl Iterator<Item = (usize, &str)> {
        self.text.lines().enumerate().map(|(i, l)| (i + 1, l))
    }
}

/// One parser-located item: free items, impl blocks and impl methods.
/// File-backed `mod x;` declarations are structural (no matchable
/// content) and never enumerated; inline modules are (their span
/// covers their contents). `ty` is set for impl blocks (the type)
/// and methods (their type). `body` is the item's inner text (block
/// statements, fields, members, or initializer); `line` is the
/// physical 1-based line of the item's start in `file`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Item {
    pub(crate) name: String,
    pub(crate) kind: String,
    pub(crate) ty: Option<String>,
    pub(crate) file: String,
    pub(crate) line: usize,
    pub(crate) body: String,
}

/// Inner text of one item: block statements for functions, fields
/// for structs, members for impls, the value for consts/statics.
/// Like `item_body` but without attributes, signature or outer
/// delimiters: the search domain for positional guards. Zero or
/// several matches panic with a typed item-lookup error.
pub(crate) fn item_inner(path: &str, item: &str) -> &'static str {
    let parsed = spans::parse_item_path(item);
    let files = files_for(path);
    let loaded: Vec<(&str, &str)> = files
        .iter()
        .map(|file| (file.as_str(), file_text(file)))
        .collect();
    let (file, from, upto) = spans::one_item_inner_span(&loaded, path, item, &parsed);
    &file_text(&file)[from..upto]
}

/// Declaration text of one item: from its first token (attributes
/// excluded) to its inner text. Function signatures live here;
/// positional guards match them only through this span, never through
/// concatenated sections. Unique-or-typed-error like `item_inner`.
pub(crate) fn item_sig(path: &str, item: &str) -> &'static str {
    let parsed = spans::parse_item_path(item);
    let files = files_for(path);
    let loaded: Vec<(&str, &str)> = files
        .iter()
        .map(|file| (file.as_str(), file_text(file)))
        .collect();
    let (file, from, upto) = spans::one_item_sig_span(&loaded, path, item, &parsed);
    &file_text(&file)[from..upto]
}

/// Declaration-order index of one item among `items_in(path)`.
/// Unique-or-typed-error like `item_inner`.
pub(crate) fn item_index(path: &str, item: &str) -> usize {
    let parsed = spans::parse_item_path(item);
    let files = files_for(path);
    let loaded: Vec<(&str, &str)> = files
        .iter()
        .map(|file| (file.as_str(), file_text(file)))
        .collect();
    let (file, line, _, _) = spans::one_item_span(&loaded, path, item, &parsed);
    let wanted = spans::match_key(&parsed);
    items_in(path)
        .iter()
        .position(|found| {
            found.file == file
                && found.line == line
                && found.name == wanted.0
                && (wanted.1.is_empty() || found.kind == wanted.1)
                && found.ty == wanted.2
        })
        .expect("split_sources: unique match enumerates")
}

/// Every matchable item of `path` in declaration order (root first,
/// depth-first through the header chain).
pub(crate) fn items_in(path: &str) -> Vec<Item> {
    let files = declaration_order_files_at(&source_root(), path)
        .unwrap_or_else(|error| panic!("split_sources: child graph invalid: {error}"));
    let mut out = Vec::new();
    for file in &files {
        let text = file_text(file);
        for raw in spans::items_in_file(file, text) {
            out.push(Item {
                name: raw.name,
                kind: raw.kind.to_string(),
                ty: raw.ty,
                file: file.clone(),
                line: raw.line,
                body: text[raw.inner_from..raw.inner_upto].to_string(),
            });
        }
    }
    out
}

/// Every matchable item of the production view of `path`: test-gated
/// children and their descendants contribute nothing; each kept file
/// contributes the items of its production-stripped text. Lines
/// address the stripped chunk text (chunk-relative, like
/// `Chunk::lines`), not physical file lines.
pub(crate) fn production_items_in(path: &str) -> Vec<Item> {
    let mut out = Vec::new();
    for chunk in production_chunks(path) {
        for raw in spans::production_items_in_text(&chunk.file, &chunk.text) {
            out.push(Item {
                name: raw.name,
                kind: raw.kind.to_string(),
                ty: raw.ty,
                file: chunk.file.clone(),
                line: raw.line,
                body: chunk.text[raw.inner_from..raw.inner_upto].to_string(),
            });
        }
    }
    out
}

/// Join chunk texts with the same rule as `read` (a newline between
/// chunks that neither end nor start with one), preserving chunk
/// order.
pub(crate) fn join_chunk_texts(chunks: &[Chunk]) -> String {
    join_texts(
        &chunks
            .iter()
            .map(|chunk| chunk.text.clone())
            .collect::<Vec<_>>(),
    )
}

/// The validated files of `path` in declaration order: the root
/// first, then each file's children in the order their `mod`
/// declarations appear (depth-first). Declaration order is the
/// defined cross-file order for positional guards; path order is an
/// artifact of filenames.
pub(crate) fn declaration_order_files_at(
    root: &std::path::Path,
    path: &str,
) -> Result<Vec<String>, ChildGraphError> {
    let files = validate_child_graph_at(root, path)?;
    let pairs = scan::scan_dir_at(root, scan::scan_dir_of(path));
    let (_paths, parent_of) = scan::descendants_of(path, &pairs);
    let in_graph: HashSet<String> = files.iter().cloned().collect();
    let mut ordered: HashMap<String, Vec<String>> = HashMap::new();
    for file in &files {
        let text = load_joined(root, file)
            .map_err(|_| ChildGraphError::MissingFile { file: file.clone() })?;
        for decl in modmap::declared_children_in(file, &text)? {
            for target in decl.targets {
                if parent_of.get(&target).is_some_and(|p| p == file) && in_graph.contains(&target) {
                    ordered.entry(file.clone()).or_default().push(target);
                }
            }
        }
    }
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut stack = vec![path.to_string()];
    while let Some(current) = stack.pop() {
        if !seen.insert(current.clone()) {
            continue;
        }
        out.push(current.clone());
        if let Some(children) = ordered.get(&current) {
            for child in children.iter().rev() {
                stack.push(child.clone());
            }
        }
    }
    debug_assert_eq!(out.len(), files.len());
    Ok(out)
}

/// Full-text chunks of `path` under an explicit `root`, in
/// declaration order.
pub(crate) fn read_chunks_at(
    root: &std::path::Path,
    path: &str,
) -> Result<Vec<Chunk>, ChildGraphError> {
    let mut chunks = Vec::new();
    for file in declaration_order_files_at(root, path)? {
        let text = load_joined(root, &file)
            .map_err(|_| ChildGraphError::MissingFile { file: file.clone() })?;
        chunks.push(Chunk { file, text });
    }
    Ok(chunks)
}

/// Files of `files` excluded from production: a file is excluded
/// when any link of its header chain is declared `#[cfg(test)]` by
/// its direct parent (whole test subtrees, not just direct test
/// children). `classify` resolves one parent's child flag; the
/// caller chooses the cached or the freshly parsed loader, but the
/// exclusion walk itself is shared by every production reader.
/// Children missing from a validated graph panic typed (resolver
/// drift only; validation fails first on undeclared children).
pub(super) fn production_excluded(
    path: &str,
    files: &[String],
    parent_of: &HashMap<String, String>,
    classify: &mut dyn FnMut(&str, &str) -> Option<bool>,
) -> HashSet<String> {
    debug_assert_eq!(files.first().map(String::as_str), Some(path));
    let mut cache: HashMap<(String, String), Option<bool>> = HashMap::new();
    let mut excluded = HashSet::new();
    for file in files.iter().skip(1) {
        let mut cursor = file.as_str();
        while cursor != path {
            let parent = parent_of
                .get(cursor)
                .expect("split_sources: broken split-from chain");
            let flag = *cache
                .entry((parent.clone(), cursor.to_string()))
                .or_insert_with(|| classify(parent, cursor));
            match flag {
                Some(true) => {
                    excluded.insert(file.clone());
                    break;
                }
                Some(false) => {}
                None => panic!(
                    "split_sources: child graph invalid: {}",
                    ChildGraphError::UndeclaredHeaderChild {
                        parent: parent.clone(),
                        child: cursor.to_string(),
                    }
                ),
            }
            cursor = parent;
        }
    }
    excluded
}

/// Production-stripped chunks of `path` under an explicit `root`,
/// in declaration order. Test-gated children and all their
/// descendants are excluded (not stripped): they are not production
/// code, mirroring `production`.
pub(crate) fn production_chunks_at(
    root: &std::path::Path,
    path: &str,
) -> Result<Vec<Chunk>, ChildGraphError> {
    let files = declaration_order_files_at(root, path)?;
    let pairs = scan::scan_dir_at(root, scan::scan_dir_of(path));
    let (_paths, parent_of) = scan::descendants_of(path, &pairs);
    let mut texts: HashMap<String, String> = HashMap::new();
    for file in &files {
        let text = load_joined(root, file)
            .map_err(|_| ChildGraphError::MissingFile { file: file.clone() })?;
        texts.insert(file.clone(), text);
    }
    let excluded = production_excluded(path, &files, &parent_of, &mut |parent, child| {
        let ast = syn::parse_file(&texts[parent])
            .unwrap_or_else(|error| panic!("split_sources: cannot parse {parent}: {error}"));
        modmap::child_test_flag_from_ast(parent, &ast, child)
    });
    let mut chunks = Vec::new();
    for file in &files {
        if excluded.contains(file) {
            continue;
        }
        chunks.push(Chunk {
            file: file.clone(),
            text: production_of_one(file, &texts[file]),
        });
    }
    Ok(chunks)
}

/// Full-text chunks of `path` in declaration order.
pub(crate) fn read_chunks(path: &str) -> Vec<Chunk> {
    read_chunks_at(&source_root(), path)
        .unwrap_or_else(|error| panic!("split_sources: child graph invalid: {error}"))
}

/// Production-stripped chunks of `path` in declaration order.
pub(crate) fn production_chunks(path: &str) -> Vec<Chunk> {
    production_chunks_at(&source_root(), path)
        .unwrap_or_else(|error| panic!("split_sources: child graph invalid: {error}"))
}

/// Full text of `path` concatenated in declaration order.
pub(crate) fn read_ordered(path: &str) -> String {
    join_chunk_texts(&read_chunks(path))
}

/// Production text of `path` concatenated in declaration order.
pub(crate) fn production_ordered(path: &str) -> String {
    join_chunk_texts(&production_chunks(path))
}

pub(super) fn files_for(path: &str) -> Vec<String> {
    file_text(path);
    validate_child_graph(path)
        .unwrap_or_else(|error| panic!("split_sources: child graph invalid: {error}"))
}

/// Locate one item by path and return exactly its source span (attributes
/// through closing delimiter). Searches the root plus every file whose
/// header chain leads to it. Zero or several matches panic naming path,
/// item and match locations. Uses, `extern crate`, macro definitions,
/// trait declarations and associated consts/types never match (fail
/// closed as zero).
pub(crate) fn item_body(path: &str, item: &str) -> &'static str {
    let parsed = spans::parse_item_path(item);
    let files = files_for(path);
    let loaded: Vec<(&str, &str)> = files
        .iter()
        .map(|file| (file.as_str(), file_text(file)))
        .collect();
    let (file, _, from, upto) = spans::one_item_span(&loaded, path, item, &parsed);
    &file_text(&file)[from..upto]
}

/// Functions of `ty` (free ones for `""`) as one text for guards that
/// cut a function out by its signature: each item, in the given order,
/// under the signature lead the guard names, such as
/// `"    pub(crate) fn attach("`. The lead's visibility and indentation
/// are the guard's own spelling, never checked here, so moving a function
/// to another child or widening it for a sibling changes nothing. Zero or
/// several functions of one name panic like `item_body`.
pub(crate) fn excerpt(path: &str, ty: &str, leads: &[&str]) -> String {
    let mut out = String::new();
    for lead in leads {
        let name: String = lead
            .rsplit_once("fn ")
            .unwrap_or_else(|| panic!("split_sources: {lead:?} leads no fn"))
            .1
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        let item = if ty.is_empty() {
            format!("fn {name}")
        } else {
            format!("{ty}::{name}")
        };
        let body = item_body(path, &item);
        let sig = item_sig(path, &item);
        let sig_at = body.find(sig).expect("an item holds its signature");
        let name_at = sig.find(&format!("fn {name}")).expect("a fn is named") + 3 + name.len();
        let indent: String = lead.chars().take_while(|c| *c == ' ').collect();
        out.push_str(&indent);
        out.push_str(&body[..sig_at]);
        out.push_str(
            lead.trim_start()
                .split_once(&name)
                .expect("the lead names it")
                .0,
        );
        out.push_str(&name);
        out.push_str(&body[sig_at + name_at..]);
        out.push_str("\n\n");
    }
    out
}

pub(super) fn join_texts(texts: &[String]) -> String {
    let mut out = String::new();
    for (index, text) in texts.iter().enumerate() {
        if index > 0 && !out.ends_with('\n') && !text.starts_with('\n') {
            out.push('\n');
        }
        out.push_str(text);
    }
    out
}

/// Every `.rs` file under `dir` as `(file, text)`, sorted, each as it
/// reads uncut: a generated part appears inside the file that includes
/// it and never on its own. A part nothing includes keeps its own row.
/// Build output and vendored code stay out. For guards that sweep a tree
/// instead of naming files.
pub(crate) fn source_files(dir: &str) -> Vec<(String, String)> {
    let root = source_root();
    let mut files = Vec::new();
    let mut stack = vec![dir.to_string()];
    while let Some(current) = stack.pop() {
        let entries = std::fs::read_dir(root.join(&current))
            .unwrap_or_else(|error| panic!("split_sources: cannot scan {current}: {error}"));
        for entry in entries {
            let entry = entry.expect("split_sources: scan entry");
            let kind = entry.file_type().expect("split_sources: scan file type");
            let name = entry.file_name().to_string_lossy().into_owned();
            let rel = format!("{current}/{name}");
            if kind.is_dir() && !matches!(name.as_str(), "target" | ".git" | "third-party") {
                stack.push(rel);
            } else if kind.is_file() && name.ends_with(".rs") {
                files.push(rel);
            }
        }
    }
    files.sort();
    assert!(!files.is_empty(), "split_sources: no source under {dir}");
    let included: HashSet<String> = files
        .iter()
        .flat_map(|file| parts_of(&root, file))
        .collect();
    files
        .into_iter()
        .filter(|file| !included.contains(file))
        .map(|file| {
            let text = file_text(&file).to_string();
            (file, text)
        })
        .collect()
}

/// The file a table of `named` files means by `rel`: `rel` itself when it
/// is named, else the nearest file up its header chain that is, else
/// `rel`. Splitting a named file further therefore moves no row, while a
/// file split out of no named one still shows up under its own name.
pub(crate) fn named_owner(rel: &str, named: &[&str]) -> String {
    let pairs = scan::scan_cached("src");
    let mut seen = HashSet::new();
    let mut current = rel;
    loop {
        if named.contains(&current) {
            return current.to_string();
        }
        if !seen.insert(current) {
            panic!("split_sources: {rel}: split-from headers form a cycle");
        }
        match pairs.iter().find(|(file, _)| file == current) {
            Some((_, parent)) => current = parent,
            None => return rel.to_string(),
        }
    }
}

/// Every file under `src/` the shipped library or binary compiles:
/// reached from a crate root without passing a `#[cfg(test)]`.
pub(crate) fn shipped_files() -> &'static HashSet<String> {
    static SHIPPED: OnceLock<HashSet<String>> = OnceLock::new();
    SHIPPED.get_or_init(|| {
        let root = source_root();
        ["src/lib.rs", "src/main.rs"]
            .into_iter()
            .flat_map(|entry| {
                cutscan_mods::closure_files_lenient(&root, entry, &|flag| flag != "test")
                    .unwrap_or_else(|error| panic!("split_sources: {error}"))
                    .files
                    .into_keys()
            })
            .filter(|file| file.starts_with("src/") && file.ends_with(".rs"))
            .collect()
    })
}
