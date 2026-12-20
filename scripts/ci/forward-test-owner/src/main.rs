//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Conservative forward-only test-owner proof. Keep historical movecheck
//! and its unmodified report/exit semantics independent of this route.

use p11scope_movecheck::{
    canon_item,
    collect::{ItemKind, chain_key, collect_file},
    git,
    moves::{FileContent, MoveReport, VerifyOptions, ViolationKind, verify_files},
    resolve::{ModuleGraph, Ownership, join_module_path, mod_path_hits},
};
use proc_macro2::{TokenStream, TokenTree};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    process::{Command, Output},
};
use syn::{
    Attribute, Item, Macro, UseTree, Visibility,
    visit::{self, Visit},
};

const LOADER: &str = "src/lib.rs";

fn git_output(root: &Path, args: &[&str]) -> Option<Output> {
    Command::new("git")
        .current_dir(root)
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .args(args)
        .output()
        .ok()
}

fn git_bytes(root: &Path, args: &[&str]) -> Option<Vec<u8>> {
    let output = git_output(root, args)?;
    output.status.success().then_some(output.stdout)
}

fn source(root: &Path, rev: &str, path: &str) -> Option<String> {
    String::from_utf8(git_bytes(root, &["show", &format!("{rev}:{path}")])?).ok()
}

fn exclusive_file(root: &Path, base: &str, head: &str, path: &str) -> Option<()> {
    // No other tracked change of any kind, including manifest or mode.
    let bytes = git_bytes(
        root,
        &[
            "diff",
            "--raw",
            "--no-abbrev",
            "--no-renames",
            "-z",
            base,
            head,
            "--",
        ],
    )?;
    let fields = bytes.split(|b| *b == 0).collect::<Vec<_>>();
    let [meta, file, b""] = fields.as_slice() else {
        return None;
    };
    let meta = std::str::from_utf8(meta)
        .ok()?
        .split(' ')
        .collect::<Vec<_>>();
    let [":100644", "100644", _, _, "M"] = meta.as_slice() else {
        return None;
    };
    (*file == path.as_bytes()).then_some(())
}

fn private(vis: &Visibility) -> bool {
    matches!(vis, Visibility::Inherited)
}

fn exact_outer(attrs: &[Attribute], test: bool) -> bool {
    attrs.iter().all(|attr| {
        if attr.path().is_ident("doc") && matches!(attr.meta, syn::Meta::NameValue(_)) {
            return true;
        }
        if test && attr.path().is_ident("test") && matches!(attr.meta, syn::Meta::Path(_)) {
            return true;
        }
        // Literal closed lint attribute only; it cannot change the
        // generated owner, conditionally remove code, or run a proc macro.
        test && attr.path().is_ident("allow")
            && attr.parse_args::<syn::Path>().ok().is_some_and(|path| {
                let expected: syn::Path = syn::parse_quote!(clippy::too_many_arguments);
                canon_item(&path) == canon_item(&expected)
            })
    })
}

fn glob_free_leaves(
    tree: &UseTree,
    mut parent: Vec<String>,
    out: &mut BTreeSet<Vec<String>>,
) -> Option<()> {
    match tree {
        UseTree::Path(p) => {
            parent.push(p.ident.to_string());
            glob_free_leaves(&p.tree, parent, out)
        }
        UseTree::Name(n) if n.ident != "self" => {
            parent.push(n.ident.to_string());
            out.insert(parent).then_some(())
        }
        UseTree::Group(g) if !g.items.is_empty() => {
            for item in &g.items {
                glob_free_leaves(item, parent.clone(), out)?;
            }
            Some(())
        }
        _ => None,
    }
}

fn approved_import_delta(a: &syn::File, b: &syn::File, changes: usize) -> Option<()> {
    let imports = |f: &syn::File| {
        f.items
            .iter()
            .filter_map(|i| match i {
                Item::Use(u) => Some((canon_item(u), u.clone())),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let a = imports(a);
    let b = imports(b);
    if a.len() != b.len() {
        return None;
    }
    let altered = a
        .iter()
        .zip(&b)
        .filter(|(l, r)| l.0 != r.0)
        .collect::<Vec<_>>();
    if altered.len() * 2 != changes || altered.len() > 1 {
        return None;
    }
    if let Some(((.., l), (.., r))) = altered.first().copied() {
        if !private(&l.vis)
            || !private(&r.vis)
            || !l.attrs.is_empty()
            || !r.attrs.is_empty()
            || l.leading_colon.is_some() != r.leading_colon.is_some()
        {
            return None;
        }
        let mut old = BTreeSet::new();
        let mut new = BTreeSet::new();
        glob_free_leaves(&l.tree, Vec::new(), &mut old)?;
        glob_free_leaves(&r.tree, Vec::new(), &mut new)?;
        if old.is_empty() || !old.is_subset(&new) || new.len() != old.len() + 1 {
            return None;
        }
        let next = new.difference(&old).next()?;
        if next.len() < 2
            || !old
                .iter()
                .any(|entry| entry[..entry.len() - 1] == next[..next.len() - 1])
        {
            return None;
        }
    }
    Some(())
}

fn hidden_tokens(tokens: TokenStream, forbidden: &[&str]) -> bool {
    tokens.into_iter().any(|t| match t {
        TokenTree::Group(g) => hidden_tokens(g.stream(), forbidden),
        TokenTree::Ident(i) => forbidden.iter().any(|name| i == *name),
        _ => false,
    })
}

#[derive(Default)]
struct BodyCheck {
    unknown: bool,
}
impl<'ast> Visit<'ast> for BodyCheck {
    fn visit_item(&mut self, _: &'ast Item) {
        self.unknown = true;
    }
    fn visit_macro(&mut self, mac: &'ast Macro) {
        let risks = [
            "include",
            "macro_rules",
            "macro_export",
            "export_name",
            "no_mangle",
            "global_asm",
            "mod",
        ];
        self.unknown |= mac
            .path
            .segments
            .last()
            .is_none_or(|p| risks.iter().any(|r| p.ident == *r))
            || hidden_tokens(mac.tokens.clone(), &risks);
    }
}

fn root_fn(tree: &syn::File, name: &str) -> Option<syn::ItemFn> {
    let mut found = tree.items.iter().filter_map(|item| match item {
        Item::Fn(f) if f.sig.ident == name => Some(f),
        _ => None,
    });
    let f = found.next()?.clone();
    found.next().is_none().then_some(f)
}

enum Local {
    Exact(String),
    NamedStruct {
        owner: String,
        fields: Vec<(String, String)>,
    },
}

fn local_item(item: &Item) -> Option<Local> {
    let Item::Struct(original) = item else {
        return Some(Local::Exact(canon_item(item)));
    };
    let syn::Fields::Named(fields) = &original.fields else {
        return Some(Local::Exact(canon_item(item)));
    };
    if !private(&original.vis)
        || !original.attrs.is_empty()
        || !original.generics.params.is_empty()
        || original.generics.where_clause.is_some()
    {
        return Some(Local::Exact(canon_item(item)));
    }
    let mut names = BTreeSet::new();
    let mut canon = Vec::new();
    for field in &fields.named {
        let name = field.ident.as_ref()?.to_string();
        if !names.insert(name.clone()) || !private(&field.vis) || !field.attrs.is_empty() {
            return None;
        }
        canon.push((name, canon_item(field)));
    }
    let mut header = original.clone();
    if let syn::Fields::Named(fields) = &mut header.fields {
        fields.named.clear();
    }
    Some(Local::NamedStruct {
        owner: canon_item(&header),
        fields: canon,
    })
}

fn outer_locals(block: &syn::Block) -> Option<Vec<Local>> {
    let mut check = BodyCheck::default();
    let mut locals = Vec::new();
    for stmt in &block.stmts {
        match stmt {
            syn::Stmt::Item(item @ (Item::Const(_) | Item::Use(_) | Item::Struct(_))) => {
                // Same outer block, same owner identities and order.
                locals.push(local_item(item)?);
                visit::visit_item(&mut check, item);
            }
            _ => check.visit_stmt(stmt),
        }
    }
    (!check.unknown).then_some(locals)
}

fn local_fields_added(old: &[Local], new: &[Local]) -> Option<usize> {
    if old.len() != new.len() {
        return None;
    }
    let mut added = 0;
    for (a, b) in old.iter().zip(new) {
        match (a, b) {
            (Local::Exact(a), Local::Exact(b)) if a == b => (),
            (
                Local::NamedStruct {
                    owner: a,
                    fields: old_fields,
                },
                Local::NamedStruct {
                    owner: b,
                    fields: new_fields,
                },
            ) if a == b && new_fields.starts_with(old_fields) => {
                added += new_fields.len() - old_fields.len();
            }
            _ => return None,
        }
    }
    (added <= 1).then_some(added)
}

fn function_change(old: Option<&syn::File>, new: &syn::File, name: &str) -> Option<usize> {
    let mut f = root_fn(new, name)?;
    if !private(&f.vis) || !exact_outer(&f.attrs, true) || f.sig.abi.is_some() {
        return None;
    }
    let locals = outer_locals(&f.block)?;
    if let Some(old) = old {
        let mut prior = root_fn(old, name)?;
        let added = local_fields_added(&outer_locals(&prior.block)?, &locals)?;
        *f.block = syn::parse_quote!({});
        *prior.block = syn::parse_quote!({});
        (canon_item(&f) == canon_item(&prior)).then_some(added)
    } else {
        locals.is_empty().then_some(0)
    }
}

#[derive(Default)]
struct IncludeCheck {
    hidden: bool,
}
impl<'ast> Visit<'ast> for IncludeCheck {
    fn visit_macro(&mut self, mac: &'ast Macro) {
        self.hidden |= hidden_tokens(mac.tokens.clone(), &["include"]);
    }
}

fn no_include_alias(root: &Path, rev: &str, changed: &str, graph: &ModuleGraph) -> Option<()> {
    // No textual alias of this module: inspect actual include literals,
    // including Rust escapes, on the modeled graph. Unexpanded includes
    // are not evidence of exclusivity.
    let output = git_output(
        root,
        &[
            "grep",
            "--full-name",
            "--text",
            "-l",
            "-z",
            "-F",
            "include",
            rev,
            "--",
            "*.rs",
        ],
    )?;
    match output.status.code()? {
        1 if output.stdout.is_empty() && output.stderr.is_empty() => return Some(()),
        0 => (),
        _ => return None,
    }
    let prefix = format!("{rev}:");
    let list = std::str::from_utf8(output.stdout.strip_suffix(&[0])?).ok()?;
    for path in list.split('\0') {
        let rel = path.strip_prefix(&prefix)?;
        let input = syn::parse_file(&source(root, rev, rel)?).ok()?;
        if graph.is_reached(rel) {
            let mut expansion = IncludeCheck::default();
            expansion.visit_file(&input);
            if expansion.hidden {
                return None;
            }
        }
        let hits = mod_path_hits(&input, rel, rev).ok()?;
        for hit in hits.includes {
            let Some(value) = hit.value else {
                if graph.is_reached(rel) {
                    return None;
                }
                continue;
            };
            let dir = rel.rsplit_once('/').map_or("", |(d, _)| d);
            if let Ok(joined) = join_module_path(dir, &value) {
                if joined.target == changed
                    || graph.is_reached(rel) && !joined.target.ends_with(".rs")
                {
                    return None;
                }
            } else if graph.is_reached(rel) {
                return None;
            }
        }
    }
    Some(())
}

fn exact_loader(
    root: &Path,
    rev: &str,
    input: &FileContent,
    graph: &ModuleGraph,
    name: &str,
) -> Option<usize> {
    if !graph.roots.contains(LOADER)
        || graph.roots.contains(&input.rel)
        || graph.ownership_of(&input.rel) != Some(Ownership::Stem)
        || graph.all_path_targets().contains(&input.rel)
    {
        return None;
    }
    let (a, b) = graph.reached_loads();
    let incoming = a
        .union(&b)
        .filter(|p| {
            graph
                .targets_from(p)
                .iter()
                .any(|(target, _)| target == &input.rel)
        })
        .collect::<Vec<_>>();
    if incoming.as_slice() != [LOADER] {
        return None;
    }
    let parent = collect_file(LOADER, &source(root, rev, LOADER)?).ok()?;
    let expected = collect_file(LOADER, &format!("#[cfg(test)] mod {name};")).ok()?;
    let mut targeting = parent.mod_decls.iter().filter(|d| {
        graph
            .edge(LOADER, d.line, &d.name)
            .is_some_and(|e| e.targets.iter().any(|target| target.target == input.rel))
    });
    let item = targeting.next()?;
    if targeting.next().is_some()
        || !item.chain.is_empty()
        || item.envelope != expected.mod_decls.first()?.envelope
    {
        return None;
    }
    let edge = graph.edge(LOADER, item.line, name)?;
    if !edge.conditional || edge.is_path || edge.targets.len() != 1 || !edge.targets[0].loadable {
        return None;
    }
    // A plain macro-generated module is outside the graph model. Refuse
    // every additional source reference to this plain identifier; this is
    // deliberately stricter than searching only for "mod".
    let seen = git_bytes(
        root,
        &[
            "grep",
            "--full-name",
            "--text",
            "-n",
            "-F",
            name,
            rev,
            "--",
            "*.rs",
            "Cargo.toml",
            "*/Cargo.toml",
        ],
    )?;
    let one = std::str::from_utf8(&seen).ok()?;
    let root_item = format!("{rev}:{LOADER}:");
    let declaration = one.strip_prefix(&root_item)?.strip_suffix('\n')?;
    let (line, literal) = declaration.split_once(':')?;
    if line.parse::<usize>().ok()? != item.line + 1 || literal.trim() != format!("mod {name};") {
        return None;
    }
    no_include_alias(root, rev, &input.rel, graph)?;
    Some(item.line)
}

fn test_edit(
    top: &Path,
    old: &[FileContent],
    new: &[FileContent],
    opts: &VerifyOptions,
    r: &MoveReport,
) -> Option<Value> {
    let [before] = old else { return None };
    let [after] = new else { return None };
    if r.move_only
        || !r.moved.is_empty()
        || !r.allowed.is_empty()
        || !r.renamed_tests.is_empty()
        || !r.pub_in_paths.is_empty()
        || before.rel != after.rel
        || r.files.len() != 1
        || r.files[0].path != before.rel
        || r.files[0].status != "modified"
    {
        return None;
    }
    let name = before.rel.strip_prefix("src/")?.strip_suffix(".rs")?;
    if name.is_empty()
        || !name.as_bytes()[0].is_ascii_lowercase()
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return None;
    }
    let mut adds = Vec::new();
    let mut changed = Vec::new();
    let mut uses = 0;
    for v in &r.violations {
        match v.kind {
            ViolationKind::Added => adds.push(v.site.as_str()),
            ViolationKind::ChangedTokens => changed.push(v.site.as_str()),
            ViolationKind::UseChanged => uses += 1,
            ViolationKind::CommentLost => (),
            _ => return None,
        }
    }
    if adds.is_empty() && changed.is_empty() && uses == 0 {
        return None;
    }
    exclusive_file(top, &opts.base_rev, &opts.head_rev, &before.rel)?;
    let old_text = syn::parse_file(&before.text).ok()?;
    let new_text = syn::parse_file(&after.text).ok()?;
    for parsed in [&old_text, &new_text] {
        let hits = mod_path_hits(parsed, &before.rel, "forward-test-owner").ok()?;
        if !hits.hits.is_empty() || !hits.includes.is_empty() || !hits.strays.is_empty() {
            return None;
        }
    }
    approved_import_delta(&old_text, &new_text, uses)?;
    let a = collect_file(&before.rel, &before.text).ok()?;
    let b = collect_file(&after.rel, &after.text).ok()?;
    let key = |i: &p11scope_movecheck::collect::NormItem| {
        (
            i.kind.word(),
            i.name.clone(),
            chain_key(&i.chain),
            i.vis_text.clone(),
            i.attrs_cfg.clone(),
        )
    };
    let index = |i: &p11scope_movecheck::collect::CollectedFile| {
        let ids = i
            .items
            .iter()
            .filter(|n| n.kind != ItemKind::Use)
            .map(key)
            .collect::<Vec<_>>();
        let mut map = BTreeMap::new();
        for (k, item) in ids
            .iter()
            .zip(i.items.iter().filter(|n| n.kind != ItemKind::Use))
        {
            if map.insert(k.clone(), item.clone()).is_some() {
                return None;
            }
        }
        Some((ids, map))
    };
    let (ordered_a, a) = index(&a)?;
    let (ordered_b, b) = index(&b)?;
    if ordered_a
        .iter()
        .ne(ordered_b.iter().filter(|k| a.contains_key(*k)))
    {
        return None;
    }
    let mut witnessed_change = Vec::new();
    let mut local_added = 0;
    for (owner, left) in &a {
        let right = b.get(owner)?;
        if left.norm != right.norm {
            if left.kind != ItemKind::Fn || !left.chain.is_empty() {
                return None;
            }
            local_added += function_change(Some(&old_text), &new_text, &left.name)?;
            witnessed_change.push(format!(
                "{} -> {}:{}",
                left.describe(),
                right.file,
                right.line
            ));
        }
    }
    let mut witnessed_add = Vec::new();
    for (_, item) in b.iter().filter(|(owner, _)| !a.contains_key(*owner)) {
        if !item.chain.is_empty() || !item.vis_text.is_empty() || !item.attrs_cfg.is_empty() {
            return None;
        }
        match item.kind {
            ItemKind::Fn => {
                function_change(None, &new_text, &item.name)?;
            }
            ItemKind::Const => {
                let one = new_text
                    .items
                    .iter()
                    .filter_map(|i| match i {
                        Item::Const(c) if c.ident == item.name => Some(c),
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                let [c] = one.as_slice() else { return None };
                let mut check = BodyCheck::default();
                check.visit_expr(&c.expr);
                if !exact_outer(&c.attrs, false) || check.unknown {
                    return None;
                }
            }
            _ => return None,
        }
        witnessed_add.push(item.describe());
    }
    adds.sort_unstable();
    changed.sort_unstable();
    witnessed_add.sort();
    witnessed_change.sort();
    if adds != witnessed_add
        || changed != witnessed_change
        || r.items_head != r.items_base + adds.len()
    {
        return None;
    }
    let parent_line = exact_loader(top, &opts.base_rev, before, &opts.base_graph, name)?;
    if exact_loader(top, &opts.head_rev, after, &opts.head_graph, name)? != parent_line {
        return None;
    }
    Some(
        json!({"path":before.rel,"loader":LOADER,"line":parent_line,"module":name,
                "kept":a.values().filter(|item| item.kind != ItemKind::Inner).count(),"added":adds.len(),"changed":changed.len(),"imports":uses/2,
                "local_fields_added":local_added}),
    )
}

fn run() -> Result<i32, Box<dyn std::error::Error>> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let [base_flag, base, head_flag, head, json_flag] = args.as_slice() else {
        return Err("expected --base REV --head REV --json".into());
    };
    let full_oid = |s: &str| {
        s.len() == 40
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    if (base_flag.as_str(), head_flag.as_str(), json_flag.as_str())
        != ("--base", "--head", "--json")
        || !full_oid(base)
        || !full_oid(head)
    {
        return Err("expected immutable Git pair".into());
    }
    let top = git::repo_toplevel()?;
    let files = git::read_revision_files(&top, base, head)?;
    let opts = VerifyOptions {
        base_rev: base.clone(),
        head_rev: head.clone(),
        base_graph: git::revision_graph(&top, base)?,
        head_graph: git::revision_graph(&top, head)?,
        scope_files: Vec::new(),
    };
    let report = verify_files(&files.base, &files.head, &opts)?;
    let proof = test_edit(&top, &files.base, &files.head, &opts, &report);
    println!(
        "{}",
        serde_json::to_string(
            &json!({"schema":"p11scope-forward-test-owner/1","report":report,"test_owner":proof})
        )?
    );
    Ok(i32::from(!report.move_only))
}

fn main() {
    match run() {
        Ok(status) => std::process::exit(status),
        Err(error) => {
            eprintln!("forward movecheck native: {error}");
            std::process::exit(2);
        }
    }
}
