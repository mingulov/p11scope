//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Revision reads: the file set from `git diff --name-status`, contents
//! from `git show`, and the `#[path]`-loaded question from a full parse of
//! every `.rs` file at the revision.
//!
//! The file set is every `.rs` file the revision range touches, with
//! rename detection off: roots always exist on both sides and children
//! are always new, so a rename entry would only mislabel a heavy split.

use std::collections::{HashMap, HashSet};
use std::process::Command;

use proc_macro2::{Spacing, TokenTree};
use quote::ToTokens;
use syn::visit::Visit;

use crate::MoveError;
use crate::moves::{FileContent, clean_path};

/// Base and head contents of one revision range.
#[derive(Debug, Default)]
pub struct RevisionFiles {
    /// (path, content) at the base revision.
    pub base: Vec<FileContent>,
    /// (path, content) at the head revision.
    pub head: Vec<FileContent>,
}

/// Read every `.rs` file that differs between `base_rev` and `head_rev`.
/// All git queries run at `top` (see [`repo_toplevel`]), so the file set
/// never depends on the caller's working directory.
pub fn read_revision_files(
    top: &std::path::Path,
    base_rev: &str,
    head_rev: &str,
) -> Result<RevisionFiles, MoveError> {
    let entries = diff_rs_files(top, base_rev, head_rev)?;
    let mut out = RevisionFiles::default();
    for (status, path) in &entries {
        if *status != 'A' {
            let text = show_file(top, base_rev, path)?;
            out.base.push(FileContent {
                rel: path.clone(),
                text,
            });
        }
        if *status != 'D' {
            let text = show_file(top, head_rev, path)?;
            out.head.push(FileContent {
                rel: path.clone(),
                text,
            });
        }
    }
    Ok(out)
}

/// Every `.rs` file of `git diff --name-status --no-renames`, as
/// (status, path). Only added, modified, deleted and type-changed files
/// occur; anything else refuses.
fn diff_rs_files(
    top: &std::path::Path,
    base_rev: &str,
    head_rev: &str,
) -> Result<Vec<(char, String)>, MoveError> {
    // From the top level the `*.rs` pathspec is tree-wide and the
    // reported paths are top-relative, whatever the caller's cwd is.
    let output = run_git_at(
        top,
        &[
            "diff",
            "--name-status",
            "--no-renames",
            "-z",
            base_rev,
            head_rev,
            "--",
            "*.rs",
        ],
    )?;
    // `-z` separates every field with NUL: `<STATUS>\0<path>\0…`.
    // (Rename detection is off, so no record carries a second path.)
    let fields: Vec<&str> = output.split('\0').collect();
    let mut entries = Vec::new();
    let mut index = 0;
    while index < fields.len() {
        if fields[index].is_empty() {
            index += 1;
            continue;
        }
        let status = fields[index];
        let path = fields.get(index + 1).copied().unwrap_or("");
        if path.is_empty() {
            return Err(MoveError::Git {
                command: "diff --name-status".to_owned(),
                message: format!("status {status:?} without a path"),
            });
        }
        let status = status.chars().next().ok_or_else(|| MoveError::Git {
            command: "diff --name-status".to_owned(),
            message: "empty status".to_owned(),
        })?;
        if !matches!(status, 'A' | 'M' | 'D' | 'T') {
            return Err(MoveError::Git {
                command: "diff --name-status".to_owned(),
                message: format!("unexpected status {status:?} for {path}"),
            });
        }
        if path.ends_with(".rs") {
            entries.push((status, path.to_owned()));
        }
        index += 2;
    }
    Ok(entries)
}

/// The content of `path` at `rev`.
fn show_file(top: &std::path::Path, rev: &str, path: &str) -> Result<String, MoveError> {
    let spec = format!("{rev}:{path}");
    run_git_at(top, &["show", spec.as_str()])
}

/// The subset of `roots` that a `#[path]` (or a `cfg_attr` carrying
/// `path`) names at `rev`. Every `.rs` file at the revision is shown and
/// parsed with `syn`, so multiline attributes, spaced openers and nested
/// positions resolve exactly as rustc sees them; a file that cannot be
/// parsed, or a `path =` value that cannot be resolved, refuses the whole
/// lookup. Error files are named `rev:path`.
pub fn path_loaded_map(
    top: &std::path::Path,
    head_rev: &str,
    roots: &[String],
) -> Result<HashSet<String>, MoveError> {
    if roots.is_empty() {
        return Ok(HashSet::new());
    }
    let basenames: HashMap<&str, Vec<&str>> = {
        let mut map: HashMap<&str, Vec<&str>> = HashMap::new();
        for root in roots {
            let base = root.rsplit('/').next().unwrap_or(root.as_str());
            map.entry(base).or_default().push(root.as_str());
        }
        map
    };
    let mut loaded = HashSet::new();
    for file in &ls_rs_files(top, head_rev)? {
        let text = show_file(top, head_rev, file)?;
        let parsed: syn::File = syn::parse_file(&text).map_err(|error| MoveError::Parse {
            file: format!("{head_rev}:{file}"),
            message: error.to_string(),
        })?;
        for hit in mod_path_hits(&parsed, file, head_rev)? {
            resolve_path_value(file, &hit.value, &basenames, &mut loaded);
        }
    }
    Ok(loaded)
}

/// Every `.rs` file at `rev`, NUL-separated (colon/space/newline-safe).
/// No pathspec: filtering happens in-process so no name shape can hide.
fn ls_rs_files(top: &std::path::Path, rev: &str) -> Result<Vec<String>, MoveError> {
    let output = run_git_at(top, &["ls-tree", "-r", "-z", "--name-only", rev])?;
    let mut files = Vec::new();
    for name in output.split('\0') {
        if name.ends_with(".rs") {
            files.push(name.to_owned());
        }
    }
    Ok(files)
}

/// A `path = "…"` value that may load a module.
#[derive(Debug)]
struct PathHit {
    /// The literal value.
    value: String,
}

/// Every load of a parsed file: literal `#[path]` values on declarations
/// outside inline modules, plus literal `path =` values inside `cfg_attr`
/// (any cfg may be active). A loader inside an inline module owns a
/// subdirectory the lookup does not model, and a loader shape inside
/// macro tokens may expand anywhere: both refuse rather than resolve
/// against the wrong directory.
fn mod_path_hits(parsed: &syn::File, file: &str, rev: &str) -> Result<Vec<PathHit>, MoveError> {
    let mut collector = PathCollector {
        hits: Vec::new(),
        error: None,
        inline_depth: 0,
    };
    collector.visit_file(parsed);
    match collector.error {
        Some((line, message)) => Err(MoveError::Unsupported {
            file: format!("{rev}:{file}"),
            line,
            kind: message,
        }),
        None => Ok(collector.hits),
    }
}

struct PathCollector {
    hits: Vec<PathHit>,
    error: Option<(usize, String)>,
    /// Enclosing inline modules. Blocks are transparent to module paths,
    /// so only inline modules count: a loader at depth 0 resolves against
    /// the declaring file's directory, while a loader deeper in owns a
    /// subdirectory the lookup does not model and refuses.
    inline_depth: usize,
}

impl<'ast> Visit<'ast> for PathCollector {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if self.error.is_some() {
            return;
        }
        if node.content.is_none() {
            match mod_decl_paths(node) {
                Ok(values) => {
                    if !values.is_empty() && self.inline_depth > 0 {
                        self.error = Some((
                            node.mod_token.span.start().line,
                            "`#[path]` loader inside an inline module; target directory unprovable"
                                .to_owned(),
                        ));
                        return;
                    }
                    for value in values {
                        self.hits.push(PathHit { value });
                    }
                }
                Err(message) => {
                    self.error = Some((node.mod_token.span.start().line, message));
                    return;
                }
            }
            return;
        }
        self.inline_depth += 1;
        syn::visit::visit_item_mod(self, node);
        self.inline_depth -= 1;
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if self.error.is_some() {
            return;
        }
        // A loader shape inside macro tokens may expand at any module
        // position, so its directory is unprovable: refuse rather than
        // resolve it against the wrong one.
        if !macro_attr_path_values(&node.tokens).is_empty() {
            self.error = Some((
                node.bang_token.span.start().line,
                "loader shape inside macro tokens; expansion position unprovable".to_owned(),
            ));
            return;
        }
        syn::visit::visit_macro(self, node);
    }
}

/// Literal `path =` values of one declaration: at most one direct
/// `#[path]`, plus any inside `cfg_attr`. A `path =` inside any other
/// attribute cannot load a module (only `#[path]` and `cfg_attr`-expanded
/// `#[path]` do), so other attributes are ignored. Anything
/// unresolvable refuses, never guesses.
fn mod_decl_paths(node: &syn::ItemMod) -> Result<Vec<String>, String> {
    let mut values = Vec::new();
    let mut direct = 0;
    for attr in &node.attrs {
        if attr.path().is_ident("path") {
            direct += 1;
            if direct > 1 {
                return Err("two #[path] values on one `mod`".to_owned());
            }
            values.push(path_attr_value(attr)?);
        } else if attr.path().is_ident("cfg_attr") {
            path_values_in_tokens(&attr.meta.to_token_stream(), &mut values, true)?;
        }
    }
    Ok(values)
}

/// The literal value of a direct `#[path]` attribute.
fn path_attr_value(attr: &syn::Attribute) -> Result<String, String> {
    let syn::Meta::NameValue(named) = &attr.meta else {
        return Err("#[path] without a value".to_owned());
    };
    let syn::Expr::Lit(expr) = &named.value else {
        return Err("#[path] value is not a literal".to_owned());
    };
    let syn::Lit::Str(text) = &expr.lit else {
        return Err("#[path] value is not a string literal".to_owned());
    };
    if text.value().is_empty() {
        return Err("empty #[path] value".to_owned());
    }
    if text.value().starts_with('/') {
        return Err("absolute #[path] value (unmappable to the repository)".to_owned());
    }
    Ok(text.value())
}

/// Literal `path = "…"` values anywhere in a token stream. Strict mode
/// (real `cfg_attr`) refuses a non-literal value; lenient mode (macro
/// innards, which may be a DSL) skips shapes it cannot resolve.
fn path_values_in_tokens(
    stream: &proc_macro2::TokenStream,
    out: &mut Vec<String>,
    strict: bool,
) -> Result<(), String> {
    let flat: Vec<TokenTree> = stream.clone().into_iter().collect();
    let mut index = 0;
    while index < flat.len() {
        match &flat[index] {
            TokenTree::Group(group) => {
                path_values_in_tokens(&group.stream(), out, strict)?;
            }
            TokenTree::Ident(name) if name == "path" => {
                let pair = (flat.get(index + 1), flat.get(index + 2));
                let (Some(TokenTree::Punct(mark)), Some(value)) = pair else {
                    index += 1;
                    continue;
                };
                if mark.as_char() != '=' || mark.spacing() != Spacing::Alone {
                    index += 1;
                    continue;
                }
                match path_assign_value(value) {
                    Ok(path) => {
                        out.push(path);
                        index += 3;
                        continue;
                    }
                    Err(message) => {
                        if strict {
                            return Err(message);
                        }
                    }
                }
            }
            _ => {}
        }
        index += 1;
    }
    Ok(())
}

/// The literal of one `path = <value>` triple.
fn path_assign_value(value: &TokenTree) -> Result<String, String> {
    let TokenTree::Literal(literal) = value else {
        return Err("non-literal path value".to_owned());
    };
    let parsed: syn::Lit =
        syn::parse_str(&literal.to_string()).map_err(|_| "non-literal path value".to_owned())?;
    match parsed {
        syn::Lit::Str(text) if !text.value().is_empty() => {
            if text.value().starts_with('/') {
                return Err("absolute path value (unmappable to the repository)".to_owned());
            }
            Ok(text.value())
        }
        _ => Err("non-literal path value".to_owned()),
    }
}

/// `#[… path = "…"]` shapes inside macro token streams: the walk descends
/// into every group, and `# […]` groups contribute their literal values
/// leniently (a DSL shape is skipped, never refused).
fn macro_attr_path_values(tokens: &proc_macro2::TokenStream) -> Vec<String> {
    let mut values = Vec::new();
    macro_attr_paths_into(tokens, &mut values);
    values
}

fn macro_attr_paths_into(tokens: &proc_macro2::TokenStream, out: &mut Vec<String>) {
    let flat: Vec<TokenTree> = tokens.clone().into_iter().collect();
    let mut index = 0;
    while index < flat.len() {
        if let TokenTree::Group(group) = &flat[index] {
            let is_attr = index > 0
                && matches!(&flat[index - 1], TokenTree::Punct(mark) if mark.as_char() == '#')
                && group.delimiter() == proc_macro2::Delimiter::Bracket;
            if is_attr {
                let _ = path_values_in_tokens(&group.stream(), out, false);
            }
            macro_attr_paths_into(&group.stream(), out);
        }
        index += 1;
    }
}

/// Resolve one `path = "…"` value against the declaring file's directory;
/// mark roots it names as loaded.
fn resolve_path_value(
    file: &str,
    value: &str,
    basenames: &HashMap<&str, Vec<&str>>,
    loaded: &mut HashSet<String>,
) {
    let Some(base) = value.rsplit('/').next() else {
        return;
    };
    let Some(roots) = basenames.get(base) else {
        return;
    };
    let dir = file.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("");
    let joined = if dir.is_empty() {
        value.to_owned()
    } else {
        format!("{dir}/{value}")
    };
    let target = clean_path(&joined);
    for root in roots {
        if target == *root {
            loaded.insert((*root).to_owned());
        }
    }
}

/// Truncate text to `limit` bytes, backing off to a character boundary.
fn truncate_text(text: &str, limit: usize) -> String {
    let mut end = limit.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// Run a git command, returning stdout or a typed error.
fn run_git(args: &[&str]) -> Result<String, MoveError> {
    run_command(Command::new("git").args(args), &args.join(" "))
}

/// Run a git command at `top`, returning stdout or a typed error.
/// Every repository query goes through here so pathspecs, reported
/// paths and `rev:path` lookups never depend on the caller's cwd.
fn run_git_at(top: &std::path::Path, args: &[&str]) -> Result<String, MoveError> {
    run_command(
        Command::new("git").current_dir(top).args(args),
        &args.join(" "),
    )
}

fn run_command(command: &mut Command, display: &str) -> Result<String, MoveError> {
    let output = command.output().map_err(|error| MoveError::Git {
        command: display.to_owned(),
        message: error.to_string(),
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stderr = truncate_text(&stderr, 500);
        return Err(MoveError::Git {
            command: display.to_owned(),
            message: format!("exit {}: {}", output.status, stderr.trim()),
        });
    }
    String::from_utf8(output.stdout).map_err(|error| MoveError::Git {
        command: display.to_owned(),
        message: format!("non-UTF-8 output: {error}"),
    })
}

/// The repository top level for the current directory. Outside a
/// worktree `rev-parse` fails and the typed error names it.
pub fn repo_toplevel() -> Result<std::path::PathBuf, MoveError> {
    Ok(std::path::PathBuf::from(
        run_git(&["rev-parse", "--show-toplevel"])?
            .trim()
            .to_owned(),
    ))
}

/// True when `path` exists at `rev`.
pub fn exists_at(top: &std::path::Path, rev: &str, path: &str) -> Result<bool, MoveError> {
    let output = Command::new("git")
        .current_dir(top)
        .args(["cat-file", "-e"])
        .arg(format!("{rev}:{path}"))
        .output()
        .map_err(|error| MoveError::Git {
            command: "cat-file -e".to_owned(),
            message: error.to_string(),
        })?;
    Ok(output.status.success())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The first `mod` declaration of a parsed snippet.
    fn first_decl(source: &str) -> syn::ItemMod {
        let parsed: syn::File = syn::parse_file(source).unwrap();
        for item in &parsed.items {
            if let syn::Item::Mod(decl) = item {
                return decl.clone();
            }
        }
        panic!("no mod declaration in {source:?}");
    }

    #[test]
    fn decl_paths_cover_attr_forms() {
        // (attribute, expected values or refusal needle)
        let rows: &[(&str, Result<&[&str], &str>)] = &[
            ("#[path = \"a.rs\"]", Ok(&["a.rs"])),
            ("#[path=\"a.rs\"]", Ok(&["a.rs"])),
            // Multiline attributes resolve: the reverse scan parses the
            // whole file, never isolated lines.
            ("#[path =\n    \"a.rs\"]", Ok(&["a.rs"])),
            ("#[ path = \"a.rs\" ]", Ok(&["a.rs"])),
            ("#[path = \"a b.rs\"]", Ok(&["a b.rs"])),
            ("#[cfg_attr(unix, path = \"u.rs\")]", Ok(&["u.rs"])),
            (
                "#[cfg_attr(\n    unix,\n    path = \"u.rs\"\n)]",
                Ok(&["u.rs"]),
            ),
            (
                "#[cfg_attr(a, path = \"x.rs\")] #[cfg_attr(b, path = \"y.rs\")]",
                Ok(&["x.rs", "y.rs"]),
            ),
            // A `path =` inside any other attribute cannot load a module.
            ("#[doc = \"path = \\\"x\\\"\"]", Ok(&[])),
            ("#[path = 42]", Err("not a string literal")),
            ("#[path]", Err("without a value")),
            ("#[path(\"a\")]", Err("without a value")),
            ("#[path = \"\"]", Err("empty")),
            ("#[path = \"/abs/a.rs\"]", Err("absolute")),
            ("#[path = \"a\"] #[path = \"b\"]", Err("two #[path]")),
            (
                "#[cfg_attr(unix, path = 42)]",
                Err("non-literal path value"),
            ),
        ];
        for (index, (attr, expected)) in rows.iter().enumerate() {
            let decl = first_decl(&format!("{attr}\nmod m;\n"));
            match expected {
                Ok(wanted) => assert_eq!(
                    mod_decl_paths(&decl).unwrap(),
                    *wanted,
                    "row {index}: {attr}"
                ),
                Err(needle) => assert!(
                    mod_decl_paths(&decl).unwrap_err().contains(needle),
                    "row {index}: {attr}"
                ),
            }
        }
    }

    #[test]
    fn token_path_values_compare_strict_and_lenient() {
        let stream: proc_macro2::TokenStream = "unix, path = \"u.rs\"".parse().unwrap();
        let mut values = Vec::new();
        path_values_in_tokens(&stream, &mut values, true).unwrap();
        assert_eq!(values, vec!["u.rs"]);
        // Longer names, doubled `=` and trailing words are not assignments.
        let stream: proc_macro2::TokenStream =
            "apath = \"x\", path == \"y\", path".parse().unwrap();
        let mut values = Vec::new();
        path_values_in_tokens(&stream, &mut values, true).unwrap();
        assert!(values.is_empty());
        // Strict mode refuses what lenient mode skips.
        let stream: proc_macro2::TokenStream = "path = 42".parse().unwrap();
        let mut values = Vec::new();
        assert!(path_values_in_tokens(&stream, &mut values, true).is_err());
        let mut values = Vec::new();
        path_values_in_tokens(&stream, &mut values, false).unwrap();
        assert!(values.is_empty());
        let stream: proc_macro2::TokenStream = "path = \"\"".parse().unwrap();
        let mut values = Vec::new();
        assert!(path_values_in_tokens(&stream, &mut values, true).is_err());
        let mut values = Vec::new();
        path_values_in_tokens(&stream, &mut values, false).unwrap();
        assert!(values.is_empty());
        // Absolute values refuse strictly (unmappable) and drop leniently.
        let stream: proc_macro2::TokenStream = "path = \"/abs/a.rs\"".parse().unwrap();
        let mut values = Vec::new();
        let error = path_values_in_tokens(&stream, &mut values, true).unwrap_err();
        assert!(error.contains("absolute"), "{error}");
        let mut values = Vec::new();
        path_values_in_tokens(&stream, &mut values, false).unwrap();
        assert!(values.is_empty());
    }

    #[test]
    fn macro_attr_shapes_over_mark_leniently() {
        // A loader shape inside macro tokens is a potential load.
        let stream: proc_macro2::TokenStream = "#[path = \"m.rs\"] mod m ;".parse().unwrap();
        assert_eq!(macro_attr_path_values(&stream), vec!["m.rs"]);
        // Bare `path =` without the attribute envelope is a DSL, not a
        // loader; non-literals never refuse here.
        let stream: proc_macro2::TokenStream = "path = \"m.rs\"".parse().unwrap();
        assert!(macro_attr_path_values(&stream).is_empty());
        let stream: proc_macro2::TokenStream = "#[path = 42]".parse().unwrap();
        assert!(macro_attr_path_values(&stream).is_empty());
        // Nested groups are descended into.
        let stream: proc_macro2::TokenStream = "outer ! { #[path = \"deep.rs\"] }".parse().unwrap();
        assert_eq!(macro_attr_path_values(&stream), vec!["deep.rs"]);
        // A leading group has no `#` before it (index 0 is never an
        // attribute), but its contents still count.
        let stream: proc_macro2::TokenStream = "{ #[path = \"g.rs\"] }".parse().unwrap();
        assert_eq!(macro_attr_path_values(&stream), vec!["g.rs"]);
        // `#` with a non-bracket group is not an attribute.
        let stream: proc_macro2::TokenStream = "# (path = \"x.rs\")".parse().unwrap();
        assert!(macro_attr_path_values(&stream).is_empty());
    }

    #[test]
    fn mod_path_hits_visit_every_position() {
        // Top-level and block positions resolve against the file's
        // directory (blocks are transparent to module paths).
        let parsed: syn::File = syn::parse_file(
            "#[path = \"top.rs\"]\nmod top;\nfn f() {\n    #[path = \"blocked.rs\"]\n    mod blocked;\n}\n",
        )
        .unwrap();
        let mut values: Vec<String> = mod_path_hits(&parsed, "lib.rs", "HEAD")
            .unwrap()
            .into_iter()
            .map(|hit| hit.value)
            .collect();
        values.sort();
        assert_eq!(values, vec!["blocked.rs", "top.rs"]);
        // A broken declaration refuses with its line.
        let parsed: syn::File =
            syn::parse_file("#[path = \"a\"] #[path = \"b\"]\nmod m;\n").unwrap();
        let error = mod_path_hits(&parsed, "lib.rs", "HEAD").unwrap_err();
        assert!(error.to_string().contains("two #[path]"), "{error}");
        assert!(error.to_string().contains("HEAD:lib.rs:2"), "{error}");
    }

    #[test]
    fn mod_path_hits_refuse_inline_and_macro_loaders() {
        // A loader inside an inline module owns a subdirectory the lookup
        // does not model.
        let parsed: syn::File =
            syn::parse_file("mod outer {\n    #[path = \"nested.rs\"]\n    mod nested;\n}\n")
                .unwrap();
        let error = mod_path_hits(&parsed, "lib.rs", "HEAD").unwrap_err();
        assert!(
            error.to_string().contains("inside an inline module"),
            "{error}"
        );
        // So does a `cfg_attr` loader there.
        let parsed: syn::File = syn::parse_file(
            "mod outer {\n    #[cfg_attr(unix, path = \"nested.rs\")]\n    mod nested;\n}\n",
        )
        .unwrap();
        let error = mod_path_hits(&parsed, "lib.rs", "HEAD").unwrap_err();
        assert!(
            error.to_string().contains("inside an inline module"),
            "{error}"
        );
        // A loader shape inside macro tokens may expand anywhere.
        let parsed: syn::File =
            syn::parse_file("macro_rules! loader {\n    () => { #[path = \"m.rs\"] mod m; };\n}\n")
                .unwrap();
        let error = mod_path_hits(&parsed, "lib.rs", "HEAD").unwrap_err();
        assert!(
            error.to_string().contains("expansion position unprovable"),
            "{error}"
        );
        // A bare declaration inside an inline module loads nothing.
        let parsed: syn::File = syn::parse_file("mod outer {\n    mod plain;\n}\n").unwrap();
        assert!(mod_path_hits(&parsed, "lib.rs", "HEAD").unwrap().is_empty());
        // Depth is restored after an inline module: a later top-level
        // loader still resolves instead of refusing.
        let parsed: syn::File =
            syn::parse_file("mod outer {\n    mod plain;\n}\n#[path = \"top.rs\"]\nmod top;\n")
                .unwrap();
        let values: Vec<String> = mod_path_hits(&parsed, "lib.rs", "HEAD")
            .unwrap()
            .into_iter()
            .map(|hit| hit.value)
            .collect();
        assert_eq!(values, vec!["top.rs"]);
    }

    #[test]
    fn resolve_path_value_joins_and_cleans() {
        let basenames: HashMap<&str, Vec<&str>> =
            [("mapped.rs", vec!["src/mapped.rs"])].into_iter().collect();
        let mut loaded = HashSet::new();
        resolve_path_value("src/lib.rs", "mapped.rs", &basenames, &mut loaded);
        assert!(loaded.contains("src/mapped.rs"));
        // Basename misses and off-target resolutions mark nothing.
        let mut loaded = HashSet::new();
        resolve_path_value("src/lib.rs", "other.rs", &basenames, &mut loaded);
        resolve_path_value("other/lib.rs", "mapped.rs", &basenames, &mut loaded);
        assert!(loaded.is_empty());
        // `..` resolves lexically.
        let mut loaded = HashSet::new();
        resolve_path_value("src/deep/lib.rs", "../mapped.rs", &basenames, &mut loaded);
        assert!(loaded.contains("src/mapped.rs"));
        let mut loaded = HashSet::new();
        resolve_path_value("other/lib.rs", "../src/mapped.rs", &basenames, &mut loaded);
        assert!(loaded.contains("src/mapped.rs"));
    }

    #[test]
    fn truncate_text_respects_length_and_boundaries() {
        assert_eq!(truncate_text("", 500), "");
        assert_eq!(truncate_text("abc", 500), "abc");
        assert_eq!(truncate_text(&"x".repeat(500), 500), "x".repeat(500));
        assert_eq!(truncate_text(&"x".repeat(501), 500), "x".repeat(500));
        let wide = format!("{}éy", "x".repeat(499));
        assert_eq!(truncate_text(&wide, 500), "x".repeat(499));
    }
}
