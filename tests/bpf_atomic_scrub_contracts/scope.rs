//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! BPF file-set scope: the compiler-visible module tree plus every
//! `include!`, checked complete. Every checker in this target walks
//! the files this module resolves, so a source file the tree cannot
//! see (a subdirectory file, an unlisted module, an `include!`
//! target) fails here instead of hiding code from the gates.
//!
//! Rules (fail closed):
//! - the tree starts at `crates/ebpf/src/main.rs` and follows every
//!   file-module declaration recursively (`#[path]` honored,
//!   `#[cfg]` ignored so every flavor is scanned). A missing module
//!   file, or a `name.rs`/`name/mod.rs` ambiguity (rustc E0583), is a
//!   problem. Inline modules carry no file.
//! - every `include!("...")` target is read, expanded in place and
//!   scanned with the including scope; a missing target or an
//!   include cycle is a problem. `include_str!`/`include_bytes!`
//!   pull data, never code, and need no expansion (their literal
//!   carries no idents for any rule to see).
//! - every `.rs` file under `crates/ebpf/src` (recursive) must be a
//!   tree file or an include target; anything else is an orphan
//!   problem. There is no per-form exemption: a new file is either
//!   wired into the tree or the gate goes red.
//!
//! The walkers take an injected file map (`relpath -> text`) so the
//! RED controls run the exact production code over synthetic trees.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::{RUST_BPF_FILES, read_source, repo_root, split_sources};

pub(crate) const BPF_SRC_DIR: &str = "crates/ebpf/src";
pub(crate) const BPF_ROOT: &str = "crates/ebpf/src/main.rs";

/// The resolved file set plus every fail-closed problem found.
pub(crate) struct TreeOutcome {
    /// Tree files in sorted order (root first by path).
    pub(crate) tree: Vec<String>,
    /// `(including file, target)` include edges resolved.
    pub(crate) includes: Vec<(String, String)>,
    /// Missing/ambiguous/cyclic problems; empty means clean.
    pub(crate) problems: Vec<String>,
}

/// The `#[path = "..."]` override on a module declaration, if any.
fn mod_path_override(item: &syn::ItemMod) -> Option<String> {
    for attr in &item.attrs {
        if !attr.path().is_ident("path") {
            continue;
        }
        if let Ok(lit) = attr.parse_args::<syn::LitStr>() {
            return Some(lit.value());
        }
    }
    None
}

/// Directory part of a `/`-joined relpath (`a/b/c.rs` -> `a/b`).
fn dir_of(path: &str) -> &str {
    path.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("")
}

/// Join a directory relpath and a `/`-separated target, resolving
/// `.` and `..` lexically (no filesystem access).
fn join_rel(dir: &str, target: &str) -> String {
    let mut parts: Vec<&str> = dir.split('/').filter(|p| !p.is_empty()).collect();
    for part in target.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    parts.join("/")
}

/// Collect `(line, target)` for every `include!("...")` in a token
/// stream, recursing into groups. The `!` distinguishes the macro
/// from a call; a qualified `std::include!` matches on its last
/// segment. `include_str!`/`include_bytes!` are data and skipped.
/// A malformed `include!` records an empty target (a problem).
fn find_includes(tokens: &[proc_macro2::TokenTree], out: &mut Vec<(usize, String)>) {
    use proc_macro2::{Delimiter, TokenTree};
    let mut index = 0;
    while index < tokens.len() {
        match &tokens[index] {
            TokenTree::Ident(ident) if ident == "include" => {
                let bang = matches!(&tokens.get(index + 1), Some(TokenTree::Punct(mark)) if mark.as_char() == '!');
                if let (true, Some(TokenTree::Group(group))) = (bang, tokens.get(index + 2))
                    && group.delimiter() == Delimiter::Parenthesis
                {
                    let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                    if let [TokenTree::Literal(lit)] = inner.as_slice()
                        && let Ok(target) = syn::parse_str::<syn::LitStr>(&lit.to_string())
                    {
                        out.push((ident.span().start().line, target.value()));
                    } else {
                        out.push((ident.span().start().line, String::new()));
                    }
                    index += 2;
                }
            }
            TokenTree::Group(group) => {
                let nested: Vec<TokenTree> = group.stream().into_iter().collect();
                find_includes(&nested, out);
            }
            _ => {}
        }
        index += 1;
    }
}

/// Resolve the module tree over `files` starting at `root`.
pub(crate) fn collect_module_tree(files: &BTreeMap<String, String>, root: &str) -> TreeOutcome {
    let mut outcome = TreeOutcome {
        tree: Vec::new(),
        includes: Vec::new(),
        problems: Vec::new(),
    };
    let mut seen = BTreeSet::new();
    let mut queue = vec![root.to_string()];
    while let Some(path) = queue.pop() {
        if !seen.insert(path.clone()) {
            continue;
        }
        let Some(text) = files.get(&path) else {
            outcome
                .problems
                .push(format!("{path}: module file is missing"));
            continue;
        };
        outcome.tree.push(path.clone());
        let parsed: syn::File = match syn::parse_str(text) {
            Ok(file) => file,
            Err(err) => {
                outcome.problems.push(format!("{path}: parse error: {err}"));
                continue;
            }
        };
        let dir = dir_of(&path);
        for item in &parsed.items {
            let syn::Item::Mod(module) = item else {
                continue;
            };
            if module.content.is_some() {
                continue;
            }
            let name = module.ident.to_string();
            if let Some(path_attr) = mod_path_override(module) {
                let target = join_rel(dir, &path_attr);
                if !files.contains_key(&target) {
                    outcome.problems.push(format!(
                        "{path}: #[path] module {name} target is missing: {target}"
                    ));
                } else {
                    queue.push(target);
                }
                continue;
            }
            let flat = format!("{dir}/{name}.rs");
            let nested = format!("{dir}/{name}/mod.rs");
            match (files.contains_key(&flat), files.contains_key(&nested)) {
                (true, true) => outcome.problems.push(format!(
                    "{path}: module {name} is ambiguous ({flat} and {nested}, rustc E0583)"
                )),
                (true, false) => queue.push(flat),
                (false, true) => queue.push(nested),
                (false, false) => outcome.problems.push(format!(
                    "{path}: module {name} has no file ({flat} or {nested})"
                )),
            }
        }
        let stream: proc_macro2::TokenStream = match text.parse() {
            Ok(stream) => stream,
            Err(err) => {
                outcome.problems.push(format!("{path}: lex error: {err}"));
                continue;
            }
        };
        let tokens: Vec<proc_macro2::TokenTree> = stream.into_iter().collect();
        let mut edges = Vec::new();
        find_includes(&tokens, &mut edges);
        for (line, target) in edges {
            if target.is_empty() {
                outcome.problems.push(format!(
                    "{path}:{line}: include! without a single string literal"
                ));
                continue;
            }
            let resolved = join_rel(dir, &target);
            if !files.contains_key(&resolved) {
                outcome.problems.push(format!(
                    "{path}:{line}: include! target is missing: {resolved}"
                ));
                continue;
            }
            outcome.includes.push((path.clone(), resolved.clone()));
            queue.push(resolved);
        }
    }
    outcome.tree.sort();
    outcome.includes.sort();
    outcome.includes.dedup();
    outcome.problems.sort();
    outcome.problems.dedup();
    outcome
}

/// Expand one token level, splicing `include!("...")` targets
/// recursively. Groups rebuild with expanded contents, so includes
/// nested in bodies and modules expand exactly where the compiler
/// sees them. `stack` is the inclusion chain (cycle detection).
/// Byte offset of a line/column position: proc_macro2 columns are
/// byte offsets within the line; `starts` holds each line's start
/// offset.
fn offset_of(starts: &[usize], line: usize, column: usize) -> usize {
    starts[line - 1] + column
}

/// Collect `(start_byte, end_byte, target)` for every
/// `include!(...)` in a token stream, recursing into groups. The
/// range covers an optional `::`-qualified path prefix plus the
/// `include!(...)` itself; a malformed macro records an empty
/// target. Token-based (comments and strings can never match),
/// but the ranges splice BYTES, so the untouched text keeps its
/// exact spelling (a token-stream reserialization corrupts real
/// files: delimiter spacing, joint puncts, literal suffixes).
fn find_include_spans(
    tokens: &[proc_macro2::TokenTree],
    starts: &[usize],
    out: &mut Vec<(usize, usize, String)>,
) {
    use proc_macro2::{Delimiter, Spacing, TokenTree};
    // A `::` separator: joint `:` then alone `:`.
    let is_colons = |tokens: &[TokenTree], at: usize| {
        matches!(&tokens[at], TokenTree::Punct(mark) if mark.as_char() == ':' && mark.spacing() == Spacing::Joint)
            && matches!(&tokens[at + 1], TokenTree::Punct(mark) if mark.as_char() == ':' && mark.spacing() == Spacing::Alone)
    };
    let mut index = 0;
    while index < tokens.len() {
        let is_include = matches!(&tokens[index], TokenTree::Ident(ident) if ident == "include")
            && matches!(&tokens.get(index + 1), Some(TokenTree::Punct(mark)) if mark.as_char() == '!')
            && matches!(&tokens.get(index + 2), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis);
        if !is_include {
            if let TokenTree::Group(group) = &tokens[index] {
                // Group spans are absolute, so the same line
                // table maps nested spans too.
                let nested: Vec<TokenTree> = group.stream().into_iter().collect();
                find_include_spans(&nested, starts, out);
            }
            index += 1;
            continue;
        }
        // Walk back over a `::`-qualified path prefix, if any
        // (`a::b::include!` or leading `::include!`).
        let mut first = index;
        while first >= 3
            && is_colons(tokens, first - 3 + 1)
            && matches!(&tokens[first - 3], TokenTree::Ident(_))
        {
            first -= 3;
        }
        if first >= 2 && is_colons(tokens, first - 2) {
            first -= 2;
        }
        let TokenTree::Group(group) = &tokens[index + 2] else {
            index += 1;
            continue;
        };
        let head = match &tokens[first] {
            TokenTree::Ident(ident) => ident.span().start(),
            TokenTree::Punct(mark) => mark.span().start(),
            _ => tokens[index].span().start(),
        };
        let end = group.span().end();
        let inner: Vec<TokenTree> = group.stream().into_iter().collect();
        let target = match inner.as_slice() {
            [TokenTree::Literal(lit)] => syn::parse_str::<syn::LitStr>(&lit.to_string())
                .map(|lit| lit.value())
                .unwrap_or_default(),
            _ => String::new(),
        };
        out.push((
            offset_of(starts, head.line, head.column),
            offset_of(starts, end.line, end.column),
            target,
        ));
        index += 3;
    }
}

/// Expand every `include!("...")` in `text` by splicing the
/// target's (recursively expanded) bytes at the macro's byte
/// range. `dir` is the including file's directory; `stack` starts
/// with the including file itself. Untouched bytes are never
/// reserialized, so the output parses exactly when the compiler's
/// own expansion would. A trailing `;` after the macro is consumed
/// with it: rustc accepts the stray semicolon but syn does not, and
/// the walkers must see what rustc sees. On a missing target, cycle
/// or malformed macro the site is left in place and a problem is
/// recorded (every consumer refuses on problems).
pub(crate) fn expand_includes(
    text: &str,
    dir: &str,
    files: &BTreeMap<String, String>,
    stack: &mut Vec<String>,
    problems: &mut Vec<String>,
) -> String {
    let stream: proc_macro2::TokenStream = match text.parse() {
        Ok(stream) => stream,
        Err(err) => {
            problems.push(format!("lex error while expanding includes: {err}"));
            return text.to_string();
        }
    };
    let tokens: Vec<proc_macro2::TokenTree> = stream.into_iter().collect();
    let mut starts = vec![0usize];
    for (at, byte) in text.bytes().enumerate() {
        if byte == b'\n' {
            starts.push(at + 1);
        }
    }
    let mut spans = Vec::new();
    find_include_spans(&tokens, &starts, &mut spans);
    if spans.is_empty() {
        // Identity: no includes, untouched bytes.
        return text.to_string();
    }
    let mut splices: Vec<(usize, usize, String)> = Vec::new();
    for (begin, end, target) in &spans {
        let begin = *begin;
        let mut end = *end;
        // Consume a directly following `;` (whitespace between).
        let mut cursor = end;
        while cursor < text.len() && text.as_bytes()[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if cursor < text.len() && text.as_bytes()[cursor] == b';' {
            end = cursor + 1;
        }
        if target.is_empty() {
            problems.push("include! without a single string literal".to_string());
            continue;
        }
        let resolved = join_rel(dir, target);
        if stack.contains(&resolved) {
            problems.push(format!("include cycle through {resolved}"));
            continue;
        }
        let Some(body) = files.get(&resolved) else {
            problems.push(format!("include! target is missing: {resolved}"));
            continue;
        };
        let child_dir = dir_of(&resolved).to_string();
        stack.push(resolved);
        let expanded = expand_includes(body, &child_dir, files, stack, problems);
        stack.pop();
        splices.push((begin, end, expanded));
    }
    if splices.is_empty() {
        return text.to_string();
    }
    // Splice back to front so earlier offsets stay valid.
    splices.sort_by_key(|splice| splice.0);
    let mut out = text.to_string();
    for (begin, end, body) in splices.into_iter().rev() {
        out.replace_range(begin..end, &body);
    }
    out
}

/// Recursively read every `.rs` file under `dir` (joined to
/// `root`), keyed by `/`-joined path under `dir`.
fn read_rs_tree(root: &Path, dir: &str, rel: &str, out: &mut BTreeMap<String, String>) {
    let full = root.join(dir).join(rel);
    let entries =
        std::fs::read_dir(&full).unwrap_or_else(|err| panic!("read {}: {err}", full.display()));
    let mut names: Vec<String> = Vec::new();
    for entry in entries {
        let entry = entry.unwrap_or_else(|err| panic!("dir entry: {err}"));
        names.push(entry.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    for name in names {
        let child = if rel.is_empty() {
            name.clone()
        } else {
            format!("{rel}/{name}")
        };
        if full.join(&name).is_dir() {
            read_rs_tree(root, dir, &child, out);
        } else if name.ends_with(".rs") {
            let key = format!("{dir}/{child}");
            let text = std::fs::read_to_string(root.join(&key))
                .unwrap_or_else(|err| panic!("read {key}: {err}"));
            out.insert(key, text);
        }
    }
}

/// Put every generated `include!("<dir>/part_NNN.rs");` part back into
/// the file that includes it and drop the part's own entry: a part is
/// text of its includer, so the rules see the file as it reads unsplit.
/// Any other `include!` stays, and a part nothing includes stays as an
/// entry of its own (an orphan).
fn join_generated_parts(root: &Path, files: &mut BTreeMap<String, String>) {
    let mut included: BTreeSet<String> = BTreeSet::new();
    for (path, text) in files.iter() {
        for target in text.lines().filter_map(split_sources::part_include_target) {
            included.insert(format!("{}/{target}", dir_of(path)));
        }
    }
    files.retain(|path, _| !included.contains(path));
    for (path, text) in files.iter_mut() {
        *text = read_source(root, path);
    }
}

/// Every `.rs` file under the BPF source directory (recursive), raw
/// text with generated parts in place, no module resolution or include expansion: the lexical
/// confinement checker's whole world. Orphan files are included on
/// purpose (a file outside the tree can become compiled later).
pub(crate) fn all_bpf_sources(root: &Path) -> BTreeMap<String, String> {
    let mut files = BTreeMap::new();
    read_rs_tree(root, BPF_SRC_DIR, "", &mut files);
    join_generated_parts(root, &mut files);
    files
}

/// Read the real tree: every `.rs` file under `crates/ebpf/src`
/// (recursive) resolved through the module tree, with includes
/// expanded. Returns `(tree path -> expanded text, problems)`.
/// Orphan files (in the directory but reachable neither as tree
/// files nor as include targets) are problems.
/// Expanded BPF sources keyed by relpath, refusing on any scope
/// problem: every tree-reading checker consumes this, so an
/// `include!` is walked inline at its site (never skipped, never
/// read raw elsewhere). A missing include, cycle or orphan fails
/// every consumer, not just the completeness test.
pub(crate) fn expanded_bpf_sources(root: &Path) -> BTreeMap<String, String> {
    let (files, problems) = scope_files(root);
    assert!(
        problems.is_empty(),
        "scope problems:\n  {}",
        problems.join("\n  ")
    );
    files
}

pub(crate) fn scope_files(root: &Path) -> (BTreeMap<String, String>, Vec<String>) {
    let mut files = BTreeMap::new();
    read_rs_tree(root, BPF_SRC_DIR, "", &mut files);
    join_generated_parts(root, &mut files);
    let outcome = collect_module_tree(&files, BPF_ROOT);
    let mut problems = outcome.problems;
    let mut known: BTreeSet<String> = outcome.tree.iter().cloned().collect();
    known.extend(outcome.includes.iter().map(|(_, target)| target.clone()));
    let mut orphans: Vec<String> = files
        .keys()
        .filter(|path| !known.contains(*path))
        .cloned()
        .collect();
    orphans.sort();
    for orphan in orphans {
        problems.push(format!(
            "{orphan}: not in the module tree or any include! (orphan source)"
        ));
    }
    let mut expanded = BTreeMap::new();
    for path in &outcome.tree {
        let text = files.get(path).cloned().unwrap_or_default();
        let mut stack = vec![path.clone()];
        let text = expand_includes(&text, dir_of(path), &files, &mut stack, &mut problems);
        expanded.insert(path.clone(), text);
    }
    problems.sort();
    problems.dedup();
    (expanded, problems)
}

/// The module tree resolves cleanly (no missing/ambiguous/cyclic
/// modules or includes, no orphans) and covers exactly the pinned
/// scan scope: a new, moved or removed BPF source fails here.
#[test]
fn rust_bpf_files_are_complete() {
    let root = repo_root();
    let (files, problems) = scope_files(&root);
    assert!(
        problems.is_empty(),
        "BPF file-set problems:\n  {}",
        problems.join("\n  ")
    );
    let mut actual: Vec<String> = files.keys().cloned().collect();
    actual.sort();
    let mut expected: Vec<String> = RUST_BPF_FILES.iter().map(|path| path.to_string()).collect();
    expected.sort();
    assert_eq!(
        actual, expected,
        "scan scope drift: register new BPF sources or remove dead ones"
    );
    // Every scope file parses: a scope the checkers cannot parse is
    // a scope they cannot see.
    for (path, text) in &files {
        syn::parse_str::<syn::File>(text)
            .unwrap_or_else(|err| panic!("parse scope file {path}: {err}"));
    }
}

/// An `include!` naming a file in a subdirectory resolves
/// relative to the including file, and a missing target is a
/// problem, not a silent skip (the file set is the checkers'
/// whole world).
#[test]
fn include_from_subdirectory_resolves() {
    let files = BTreeMap::from([
        (
            "main.rs".to_string(),
            "include!(\"sub/part.rs\");\n".to_string(),
        ),
        ("sub/part.rs".to_string(), "fn part() {}\n".to_string()),
    ]);
    let outcome = collect_module_tree(&files, "main.rs");
    assert!(
        outcome.problems.is_empty(),
        "problems: {:?}",
        outcome.problems
    );
    assert!(
        outcome.tree.contains(&"sub/part.rs".to_string()),
        "tree: {:?}",
        outcome.tree
    );
    assert!(
        outcome
            .includes
            .contains(&("main.rs".to_string(), "sub/part.rs".to_string())),
        "edges: {:?}",
        outcome.includes
    );
    let missing = BTreeMap::from([(
        "main.rs".to_string(),
        "include!(\"sub/gone.rs\");\n".to_string(),
    )]);
    let outcome = collect_module_tree(&missing, "main.rs");
    assert!(
        outcome
            .problems
            .iter()
            .any(|problem| problem.contains("include! target is missing")),
        "missing include must be a problem: {:?}",
        outcome.problems
    );
}

/// Expansion splices the included body at the `include!` site:
/// walkers see the body inline (no raw `include!` survives, and
/// the body lands between its neighbors).
#[test]
fn expand_splices_include_inline() {
    let files = BTreeMap::from([("sub/part.rs".to_string(), "fn part() {}\n".to_string())]);
    let mut stack = vec!["main.rs".to_string()];
    let mut problems = Vec::new();
    let out = expand_includes(
        "fn a() {}\ninclude!(\"sub/part.rs\");\nfn b() {}\n",
        "",
        &files,
        &mut stack,
        &mut problems,
    );
    assert!(problems.is_empty(), "problems: {problems:?}");
    assert!(!out.contains("include"), "include! survives: {out:?}");
    let (before, spliced, after) = (
        out.find("fn a").unwrap(),
        out.find("part").unwrap(),
        out.find("fn b").unwrap(),
    );
    assert!(before < spliced && spliced < after, "splice order: {out:?}");
    // The splice must parse: a token-stream reserialization
    // corrupted real files here (lost items, unparseable text).
    syn::parse_str::<syn::File>(&out).unwrap_or_else(|err| panic!("spliced output parses: {err}"));
}
