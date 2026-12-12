//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! `#[path]` resolution: where a module declaration loads its file, and
//! which `#[path]` positions refuse.
//!
//! Resolution follows rustc (probed on 1.99.1, confirmed by the compiling
//! tree): a top-level `#[path]` joins onto the declaring file's directory
//! (`src/attach.rs` plus `attach/x.rs` loads `src/attach/x.rs`); inside
//! inline modules the value joins onto the nested module directory, which
//! is the file's directory plus the chain for `mod.rs` files and crate
//! roots, and the file's directory plus its stem plus the chain otherwise
//! (`src/outer.rs`, `mod inner`, `leaf.rs` loads
//! `src/outer/inner/leaf.rs`). Absolute values and values escaping the
//! repository top refuse instead of mapping to a plausible in-tree path.
//!
//! [`check_path_attrs`] refuses every `#[path]` the verifier cannot
//! follow: values that cannot resolve, attributes outside a module
//! declaration (found by span difference, so every item, member, field,
//! pattern and statement position is covered uniformly), and `#[path]`
//! shapes inside macro tokens (whose expansion position is unprovable).
//! `cfg_attr`-carried `path =` pairs are not `#[path]` attributes and
//! stay with the declaration-form check, which rejects them.

use std::collections::HashSet;

use syn::spanned::Spanned;
use syn::visit::Visit;

use crate::MoveError;

/// A resolved `#[path]` value: the repo-relative target plus the base
/// directory it joined against (the base spells the expected form).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    /// Repo-relative target with `/` separators.
    pub target: String,
    /// The joined base directory (`""` for the repository top).
    pub base: String,
}

/// Why a `#[path]` value cannot resolve to a repository file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolveError {
    /// An absolute value, unmappable to any checkout.
    Absolute,
    /// A `..` that climbs above the repository top.
    EscapesTop,
}

impl ResolveError {
    /// The typed refusal kind for `value`, always naming `#[path]`.
    pub fn kind(self, value: &str) -> String {
        match self {
            ResolveError::Absolute => {
                format!("absolute #[path] value {value:?} (unmappable to the repository)")
            }
            ResolveError::EscapesTop => {
                format!("#[path] value {value:?} escapes the repository top")
            }
        }
    }
}

/// Resolve `value` against the declaring `file` and its enclosing inline
/// `chain` (outermost first). Callers reject empty and non-string values
/// before this runs; only absolute and top-escaping values refuse here.
pub fn resolve_target(file: &str, chain: &[String], value: &str) -> Result<Resolved, ResolveError> {
    if value.starts_with('/') {
        return Err(ResolveError::Absolute);
    }
    let base = decl_base(file, chain);
    let mut parts: Vec<&str> = if base.is_empty() {
        Vec::new()
    } else {
        base.split('/').collect()
    };
    let mut depth = parts.len();
    for part in value.split('/') {
        if part.is_empty() || part == "." {
            continue;
        } else if part == ".." {
            if depth == 0 {
                return Err(ResolveError::EscapesTop);
            }
            parts.pop();
            depth -= 1;
        } else {
            parts.push(part);
            depth += 1;
        }
    }
    Ok(Resolved {
        target: parts.join("/"),
        base,
    })
}

/// The base directory a `#[path]` value joins against: the declaring
/// file's directory for top-level declarations, plus the inline chain
/// below it for nested ones. `mod.rs` files and crate roots append the
/// chain directly; other files append their stem first (probed rustc).
pub fn decl_base(file: &str, chain: &[String]) -> String {
    let dir = crate::moves::dirname(file);
    if chain.is_empty() {
        return dir;
    }
    let owned = if crate::moves::is_mod_rs(file) || is_crate_root(file) {
        dir
    } else {
        join_dir(&dir, crate::moves::file_stem(file))
    };
    chain
        .iter()
        .fold(owned, |base, segment| join_dir(&base, segment))
}

/// True for files that own no stem directory: `main.rs`/`lib.rs`/`build.rs`
/// anywhere, direct children of a `src/bin/` directory, and top-level
/// `tests/`/`benches/`/`examples/` roots (repository top or `crates/*/`).
/// Manifest-declared roots (`[[bin]]` elsewhere) are not read and fall
/// back to the stem rule, which can only mismatch, never false-prove.
pub fn is_crate_root(rel: &str) -> bool {
    let name = rel.rsplit('/').next().unwrap_or(rel);
    if name == "main.rs" || name == "lib.rs" || name == "build.rs" {
        return true;
    }
    let dir = crate::moves::dirname(rel);
    if dir == "src/bin" {
        return true;
    }
    if let Some(rest) = dir.strip_prefix("crates/")
        && rest.ends_with("/src/bin")
        && dir.split('/').count() == 4
    {
        return true;
    }
    for top in ["tests", "benches", "examples"] {
        if dir == top {
            return true;
        }
        if dir.starts_with("crates/")
            && dir.ends_with(&format!("/{top}"))
            && dir.split('/').count() == 3
        {
            return true;
        }
    }
    false
}

/// Join a directory and one segment.
fn join_dir(dir: &str, segment: &str) -> String {
    if dir.is_empty() {
        segment.to_owned()
    } else {
        format!("{dir}/{segment}")
    }
}

/// Refuse every `#[path]` in one compared file that the verifier cannot
/// follow: unresolvable declaration values (malformed, duplicated,
/// absolute, top-escaping), attributes outside a module declaration, and
/// loader shapes inside macro tokens. Resolvable declaration values pass
/// here; declaration validation decides them.
pub fn check_path_attrs(rel: &str, text: &str) -> Result<(), MoveError> {
    let parsed: syn::File = syn::parse_file(text).map_err(|error| MoveError::Parse {
        file: rel.to_owned(),
        message: error.to_string(),
    })?;
    let mut walk = PathWalk {
        rel,
        chain: Vec::new(),
        spans: Vec::new(),
        decl_spans: HashSet::new(),
        error: None,
    };
    walk.visit_file(&parsed);
    if let Some((line, kind)) = walk.error {
        return Err(MoveError::Unsupported {
            file: rel.to_owned(),
            line,
            kind,
        });
    }
    for (key, line) in &walk.spans {
        if !walk.decl_spans.contains(key) {
            return Err(MoveError::Unsupported {
                file: rel.to_owned(),
                line: *line,
                kind: "`#[path]` outside a module declaration (loader unprovable)".to_owned(),
            });
        }
    }
    Ok(())
}

/// A source span as comparable bounds. Attribute nodes are shared, so a
/// declaration's spans collected in [`PathWalk::visit_item_mod`] equal
/// the same nodes' spans collected in `visit_attribute`.
type SpanKey = (usize, usize, usize, usize);

/// Key bounds of a span.
fn span_key(span: proc_macro2::Span) -> SpanKey {
    let start = span.start();
    let end = span.end();
    (start.line, start.column, end.line, end.column)
}

/// The position walk: every `path` attribute span, the declaration subset
/// of those spans with resolved values, and the first refusal.
struct PathWalk<'a> {
    /// Display path for refusals.
    rel: &'a str,
    /// Enclosing inline modules, outermost first.
    chain: Vec<String>,
    /// Every direct `#[path]` span in visit order, with its line.
    spans: Vec<(SpanKey, usize)>,
    /// The spans that sit on a module declaration.
    decl_spans: HashSet<SpanKey>,
    /// The first refusal, if any.
    error: Option<(usize, String)>,
}

impl PathWalk<'_> {
    /// Record the first refusal.
    fn refuse(&mut self, line: usize, kind: String) {
        if self.error.is_none() {
            self.error = Some((line, kind));
        }
    }

    /// The literal of one direct `#[path]` attribute, or why it cannot
    /// name a file (same reasons as the collector).
    fn attr_value(attr: &syn::Attribute) -> Result<String, &'static str> {
        let syn::Meta::NameValue(named) = &attr.meta else {
            return Err("non-string");
        };
        let syn::Expr::Lit(literal) = &named.value else {
            return Err("non-string");
        };
        let syn::Lit::Str(text) = &literal.lit else {
            return Err("non-string");
        };
        let value = text.value();
        if value.is_empty() {
            return Err("empty");
        }
        Ok(value)
    }
}

impl<'ast> Visit<'ast> for PathWalk<'_> {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if self.error.is_some() {
            return;
        }
        if node.content.is_none() {
            let paths: Vec<&syn::Attribute> = node
                .attrs
                .iter()
                .filter(|attr| attr.path().is_ident("path"))
                .collect();
            for attr in &paths {
                self.decl_spans.insert(span_key(attr.span()));
            }
            if paths.len() > 1 {
                self.refuse(
                    paths[1].span().start().line,
                    "duplicated #[path]".to_owned(),
                );
                return;
            }
            if let Some(attr) = paths.first() {
                let line = attr.span().start().line;
                match Self::attr_value(attr) {
                    Ok(value) => {
                        if let Err(error) = resolve_target(self.rel, &self.chain, &value) {
                            self.refuse(line, error.kind(&value));
                            return;
                        }
                    }
                    Err(reason) => {
                        self.refuse(line, format!("malformed #[path] ({reason})"));
                        return;
                    }
                }
            }
        }
        if node.content.is_some() {
            self.chain.push(node.ident.to_string());
        }
        syn::visit::visit_item_mod(self, node);
        if node.content.is_some() {
            self.chain.pop();
        }
    }

    fn visit_attribute(&mut self, node: &'ast syn::Attribute) {
        if self.error.is_some() {
            return;
        }
        if node.path().is_ident("path") {
            self.spans
                .push((span_key(node.span()), node.span().start().line));
        }
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if self.error.is_some() {
            return;
        }
        // Macro tokens are opaque, at every macro position (item macros
        // arrive here through the default item visitor): a loader shape
        // inside may expand at any module position, so its directory is
        // unprovable.
        if let Some(line) = crate::scan::path_attr_line(&node.tokens) {
            self.refuse(
                line,
                "`#[path]` shape inside macro tokens (expansion position unprovable)".to_owned(),
            );
            return;
        }
        syn::visit::visit_macro(self, node);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// (file, chain, value, expected target or refusal needle).
    fn resolve_case(file: &str, chain: &[&str], value: &str) -> Result<Resolved, ResolveError> {
        let chain: Vec<String> = chain.iter().map(|name| (*name).to_owned()).collect();
        resolve_target(file, &chain, value)
    }

    #[test]
    fn resolution_table() {
        // (file, chain, value, expected target)
        let ok: &[(&str, &[&str], &str, &str)] = &[
            // Top-level joins the declaring file's directory, whatever
            // the file kind.
            ("src/parent.rs", &[], "child.rs", "src/child.rs"),
            (
                "src/parent.rs",
                &[],
                "parent/child.rs",
                "src/parent/child.rs",
            ),
            ("src/a/mod.rs", &[], "child.rs", "src/a/child.rs"),
            ("tests/foo.rs", &[], "foo/child.rs", "tests/foo/child.rs"),
            ("child.rs", &[], "sib.rs", "sib.rs"),
            // Cleaning: `.`, inner `..`, doubled slashes.
            ("src/a.rs", &[], "./b.rs", "src/b.rs"),
            ("src/a.rs", &[], "x/../b.rs", "src/b.rs"),
            ("src/a.rs", &[], "x//b.rs", "src/x/b.rs"),
            // A `..` that stays in-tree lands at the top.
            ("src/a.rs", &[], "../top.rs", "top.rs"),
            // Nested: `mod.rs` and crate roots append the chain to the
            // file's directory.
            ("src/a/mod.rs", &["m"], "../child.rs", "src/a/child.rs"),
            (
                "src/lib.rs",
                &["outer"],
                "engine/parent.rs",
                "src/outer/engine/parent.rs",
            ),
            ("src/main.rs", &["m"], "leaf.rs", "src/m/leaf.rs"),
            (
                "tests/foo.rs",
                &["m"],
                "../foo/child.rs",
                "tests/foo/child.rs",
            ),
            // Nested: other files append their stem first (probed).
            (
                "src/outer.rs",
                &["inner"],
                "leaf.rs",
                "src/outer/inner/leaf.rs",
            ),
            (
                "src/parent.rs",
                &["m"],
                "../child.rs",
                "src/parent/child.rs",
            ),
            (
                "src/parent.rs",
                &["a", "b"],
                "../../child.rs",
                "src/parent/child.rs",
            ),
            // Descending then climbing back past the base lands at top.
            ("src/a.rs", &[], "a/../../x.rs", "x.rs"),
        ];
        for (index, (file, chain, value, want)) in ok.iter().enumerate() {
            assert_eq!(
                resolve_case(file, chain, value)
                    .as_ref()
                    .map(|hit| hit.target.as_str()),
                Ok(*want),
                "row {index}: {file} {chain:?} {value:?}"
            );
        }
        // (file, chain, value, expected refusal)
        let refuse: &[(&str, &[&str], &str, ResolveError)] = &[
            ("src/a.rs", &[], "/abs/x.rs", ResolveError::Absolute),
            ("src/a.rs", &["m"], "/abs/x.rs", ResolveError::Absolute),
            ("src/a.rs", &[], "../../x.rs", ResolveError::EscapesTop),
            ("a.rs", &[], "../x.rs", ResolveError::EscapesTop),
            (
                "src/parent.rs",
                &["m"],
                "../../../../x.rs",
                ResolveError::EscapesTop,
            ),
        ];
        for (index, (file, chain, value, want)) in refuse.iter().enumerate() {
            assert_eq!(
                resolve_case(file, chain, value)
                    .as_ref()
                    .map_err(|error| *error),
                Err(*want),
                "row {index}: {file} {chain:?} {value:?}"
            );
        }
    }

    #[test]
    fn base_table() {
        let to_chain = |names: &[&str]| {
            names
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>()
        };
        // (file, chain, expected base)
        let rows: &[(&str, &[&str], &str)] = &[
            ("src/parent.rs", &[], "src"),
            ("src/a/mod.rs", &[], "src/a"),
            ("top.rs", &[], ""),
            ("src/parent.rs", &["m"], "src/parent/m"),
            ("src/a/mod.rs", &["m"], "src/a/m"),
            ("src/lib.rs", &["outer"], "src/outer"),
            ("src/main.rs", &["m"], "src/m"),
            ("tests/foo.rs", &["m"], "tests/m"),
            ("crates/x/tests/cli.rs", &["m"], "crates/x/tests/m"),
            ("src/bin/tool.rs", &["m"], "src/bin/m"),
            ("src/parent.rs", &["a", "b"], "src/parent/a/b"),
            ("child.rs", &["m"], "child/m"),
        ];
        for (index, (file, chain, want)) in rows.iter().enumerate() {
            assert_eq!(
                decl_base(file, &to_chain(chain)),
                (*want).to_owned(),
                "row {index}: {file} {chain:?}"
            );
        }
    }

    #[test]
    fn root_table() {
        let roots = [
            "src/main.rs",
            "src/lib.rs",
            "build.rs",
            "crates/x/build.rs",
            "src/bin/tool.rs",
            "crates/x/src/bin/tool.rs",
            "src/bin/main.rs",
            "tests/foo.rs",
            "crates/discover/tests/cli.rs",
            "benches/load.rs",
            "crates/x/benches/load.rs",
            "examples/demo.rs",
            "crates/x/examples/demo.rs",
        ];
        for rel in roots {
            assert!(is_crate_root(rel), "{rel} is a root");
        }
        let modules = [
            "src/parent.rs",
            "src/a/mod.rs",
            "src/mod.rs",
            "src/bin/tool/child.rs",
            "tests/foo/child.rs",
            "crates/x/tests/cli/child.rs",
            "src/bin.rs",
            "tests.rs",
        ];
        for rel in modules {
            assert!(!is_crate_root(rel), "{rel} is a module file");
        }
    }

    #[test]
    fn walk_positions() {
        // (source, expected refusal needle or success)
        let rows: &[(&str, Option<&str>)] = &[
            ("#[path = \"b.rs\"]\nmod b;\n", None),
            ("mod m {\n    #[path = \"c.rs\"]\n    mod c;\n}\n", None),
            ("fn f() {\n    mod m;\n}\n", None),
            ("fn f() {\n    #[path = \"m.rs\"]\n    mod m;\n}\n", None),
            ("#[cfg_attr(unix, path = \"u.rs\")]\nmod m;\n", None),
            ("#[doc = \"#[path]\"]\nfn f() {}\n", None),
            ("macro_rules! m {\n    () => {};\n}\n", None),
            (
                "#[path = \"x.rs\"]\nmod m {\n    fn f() {}\n}\n",
                Some("outside a module declaration"),
            ),
            (
                "#[path = \"x.rs\"]\nfn f() {}\n",
                Some("outside a module declaration"),
            ),
            (
                "struct S {\n    #[path = \"x.rs\"]\n    field: u32,\n}\n",
                Some("outside a module declaration"),
            ),
            (
                "impl S {\n    #[path = \"x.rs\"]\n    fn f(&self) {}\n}\n",
                Some("outside a module declaration"),
            ),
            (
                "my_macro! {\n    #[path = \"x.rs\"]\n    mod hidden;\n}\n",
                Some("inside macro tokens"),
            ),
            (
                "fn f() {\n    my_macro! {\n        #[path = \"x.rs\"]\n    }\n}\n",
                Some("inside macro tokens"),
            ),
            (
                "#[path = 42]\nmod m;\n",
                Some("malformed #[path] (non-string)"),
            ),
            ("#[path]\nmod m;\n", Some("malformed #[path] (non-string)")),
            (
                "#[path = SOME_CONST]\nmod m;\n",
                Some("malformed #[path] (non-string)"),
            ),
            ("#[path = \"\"]\nmod m;\n", Some("malformed #[path]")),
            (
                "#[path = \"a.rs\"]\n#[path = \"b.rs\"]\nmod m;\n",
                Some("duplicated #[path]"),
            ),
            (
                "#[path = \"/abs/x.rs\"]\nmod m;\n",
                Some("absolute #[path]"),
            ),
            (
                "mod m {\n    #[path = \"/abs/x.rs\"]\n    mod c;\n}\n",
                Some("absolute #[path]"),
            ),
            (
                "#[path = \"../../x.rs\"]\nmod m;\n",
                Some("escapes the repository top"),
            ),
            // Three climbs from a nested base land exactly at the top.
            (
                "mod m {\n    #[path = \"../../../x.rs\"]\n    mod c;\n}\n",
                None,
            ),
            // The second sibling inline resolves against its own chain:
            // four climbs escape from depth three.
            (
                "mod m {\n    #[path = \"ok.rs\"]\n    mod a;\n}\nmod n {\n    #[path = \"../../../../x.rs\"]\n    mod b;\n}\n",
                Some("escapes the repository top"),
            ),
            // Two triggers refuse on the first, in file order.
            (
                "#[path = 42]\nmod a;\n#[path = \"/abs/x.rs\"]\nmod b;\n",
                Some("malformed #[path]"),
            ),
        ];
        for (index, (source, needle)) in rows.iter().enumerate() {
            match (check_path_attrs("src/a.rs", source), needle) {
                (Ok(()), None) => {}
                (Err(error), Some(needle)) => assert!(
                    error.to_string().contains(needle),
                    "row {index}: {error} never mentions {needle:?}"
                ),
                (Ok(()), Some(needle)) => {
                    panic!("row {index}: expected refusal mentioning {needle:?}, got success")
                }
                (Err(error), None) => {
                    panic!("row {index}: expected success, got refusal: {error}")
                }
            }
        }
    }

    #[test]
    fn walk_maps_unparseable_text() {
        let error = check_path_attrs("src/a.rs", "fn {").unwrap_err();
        assert!(
            matches!(error, MoveError::Parse { .. }),
            "expected a parse error, got {error}"
        );
    }
}
