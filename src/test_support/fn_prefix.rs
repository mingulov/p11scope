//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Line-parse `fn`/`mod` definition names for source-gate sweeps.
//!
//! Fixed prefix lists (`"pub(crate) fn "`, `"pub fn "`, `"fn "`) miss
//! visibility forms (`pub(super)`, `pub(in …)`, `pub(self)`) and silently
//! misattribute a site to the wrong function: the window then starts at
//! another function, which fails red or false-passes depending on what
//! the window holds. Every gate that names a definition from a source
//! line parses here instead of listing prefixes (B-1 class closure).
//!
//! Contract: callers pass one source line (leading whitespace allowed).
//! Comment-only lines never match (nothing to strip: `/`, `#` and `*`
//! start no production). A definition split across lines (visibility on
//! one line, `fn` on the next) never matches either; rustfmt keeps the
//! opener on one line, and an unseen shape fails closed at the caller's
//! `expect`/window check, never as a wrong name.

/// The function name defined on `line`, if it defines one.
///
/// Accepts every visibility (`pub`, `pub(crate)`, `pub(super)`,
/// `pub(self)`, `pub(in path)`, with or without a space before the
/// parenthesis) and any order of `async`/`const`/`unsafe`/`extern "…"`
/// qualifiers, then `fn name(` or `fn name<`. Anything else (calls,
/// declarations without a body opener, macro fragments like `fn $name`)
/// yields `None`.
pub(crate) fn fn_def_name(line: &str) -> Option<String> {
    def_name(line, "fn")
}

/// The module name defined on `line`, if it defines one: same
/// visibility handling as [`fn_def_name`], then `mod name` followed by
/// `;`, `{`, or end of line.
pub(crate) fn mod_def_name(line: &str) -> Option<String> {
    def_name(line, "mod")
}

/// [`fn_def_name`], but only at column zero: for tail sweeps, where an
/// indented `fn` sits inside a test module and must not match.
pub(crate) fn fn_def_name_col0(line: &str) -> Option<String> {
    if line.starts_with([' ', '\t']) {
        return None;
    }
    fn_def_name(line)
}

/// [`mod_def_name`], but only at column zero: see [`fn_def_name_col0`].
pub(crate) fn mod_def_name_col0(line: &str) -> Option<String> {
    if line.starts_with([' ', '\t']) {
        return None;
    }
    mod_def_name(line)
}

/// True when `lines[index]` opens the `tests` module in inline or split
/// form: the line's trailing declaration parses via [`mod_def_name`] as
/// `tests` (any visibility; `{`, `;`, or bare), with `#[cfg(test)]` on the
/// same line or within 5 lines above. Covers the two-line declaration,
/// the mover's canonical one-line declaration (`#[cfg(test)] #[path =
/// "..."] mod tests;`), and the inline opener; a non-gated `mod tests`
/// never matches.
pub(crate) fn tests_opener_at(lines: &[&str], index: usize) -> bool {
    let Some(line) = lines.get(index) else {
        return false;
    };
    if mod_def_name(strip_leading_attrs(line.trim_start())).as_deref() != Some("tests") {
        return false;
    }
    if line.contains("#[cfg(test)]") {
        return true;
    }
    let from = index.saturating_sub(5);
    lines[from..index]
        .iter()
        .any(|above| above.trim() == "#[cfg(test)]")
}

/// Remove leading `#[…]` attributes from a declaration line, so a
/// trailing `mod` parses. Brackets inside string literals never close.
fn strip_leading_attrs(mut decl: &str) -> &str {
    while let Some(rest) = decl.strip_prefix("#[") {
        let mut end = None;
        let mut in_string = false;
        let mut escaped = false;
        for (offset, char) in rest.char_indices() {
            if escaped {
                escaped = false;
            } else if in_string {
                if char == '"' {
                    in_string = false;
                } else if char == '\\' {
                    escaped = true;
                }
            } else if char == '"' {
                in_string = true;
            } else if char == ']' {
                end = Some(offset);
                break;
            }
        }
        let Some(end) = end else {
            return decl;
        };
        decl = rest[end + 1..].trim_start();
    }
    decl
}

/// The nearest enclosing function above `site`: the first `fn`
/// definition scanning upward, by name, with its line index.
/// `(String::new(), 0)` when no definition precedes the site.
pub(crate) fn enclosing_fn(lines: &[&str], site: usize) -> (String, usize) {
    for index in (0..site).rev() {
        if let Some(name) = fn_def_name(lines[index]) {
            return (name, index);
        }
    }
    (String::new(), 0)
}

/// Shared `fn`/`mod` definition parser: visibility, qualifiers
/// (`fn` only), the keyword, the name, and the opener check.
fn def_name(line: &str, keyword: &str) -> Option<String> {
    let mut rest = line.trim_start();
    rest = strip_visibility(rest)?;
    if keyword == "fn" {
        rest = strip_fn_qualifiers(rest);
    }
    rest = strip_keyword(rest, keyword)?;
    let end = rest
        .find(|char: char| !(char.is_ascii_alphanumeric() || char == '_'))
        .unwrap_or(rest.len());
    let name = rest[..end].to_string();
    if name.is_empty() {
        return None;
    }
    let after = rest[end..].trim_start();
    let opener_ok = if keyword == "fn" {
        after.starts_with('(') || after.starts_with('<')
    } else {
        after.starts_with(';') || after.starts_with('{') || after.is_empty()
    };
    opener_ok.then_some(name)
}

/// Strip one leading `pub[(…)]` group, if present. Returns `None`
/// when `pub` starts a longer word (`publisher`) or the parenthesis
/// never balances.
fn strip_visibility(line: &str) -> Option<&str> {
    let rest = match line.strip_prefix("pub") {
        Some(rest) => rest,
        None => return Some(line),
    };
    let after_pub = rest.strip_prefix(' ').unwrap_or(rest);
    let after_pub = after_pub.trim_start();
    if let Some(balanced) = after_pub.strip_prefix('(') {
        let mut depth = 1usize;
        for (offset, char) in balanced.char_indices() {
            match char {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(balanced[offset + 1..].trim_start());
                    }
                }
                _ => {}
            }
        }
        return None;
    }
    if rest.is_empty() {
        return None;
    }
    let first = rest.as_bytes()[0];
    if first.is_ascii_alphanumeric() || first == b'_' {
        return None;
    }
    Some(rest.trim_start())
}

/// Strip `async`/`const`/`unsafe`/`extern "…"` qualifiers in any order.
fn strip_fn_qualifiers(mut line: &str) -> &str {
    loop {
        let next = ["async", "const", "unsafe"]
            .iter()
            .find_map(|word| strip_word(line, word))
            .or_else(|| strip_extern(line));
        let Some(stripped) = next else {
            break;
        };
        line = stripped;
    }
    line
}

/// Strip one qualifier word plus the whitespace after it.
fn strip_word<'a>(line: &'a str, word: &str) -> Option<&'a str> {
    let rest = line.strip_prefix(word)?;
    let first = *rest.as_bytes().first()?;
    if first.is_ascii_alphanumeric() || first == b'_' {
        return None;
    }
    Some(rest.trim_start())
}

/// Strip `extern` plus its optional `"abi"` literal.
fn strip_extern(line: &str) -> Option<&str> {
    let rest = strip_word(line, "extern")?;
    if !rest.starts_with('"') {
        return Some(rest);
    }
    let end = rest[1..].find('"')?;
    Some(rest[end + 2..].trim_start())
}

/// Strip the `fn`/`mod` keyword plus the whitespace after it.
fn strip_keyword<'a>(line: &'a str, keyword: &str) -> Option<&'a str> {
    strip_word(line, keyword)
}

#[cfg(test)]
mod tests {
    use super::{enclosing_fn, fn_def_name, fn_def_name_col0, mod_def_name, mod_def_name_col0};

    #[test]
    fn fn_forms_parse() {
        let cases = [
            ("fn plain(", Some("plain")),
            ("    fn indented(", Some("indented")),
            ("pub fn public(", Some("public")),
            ("pub(crate) fn restricted(", Some("restricted")),
            ("pub (crate) fn spaced(", Some("spaced")),
            ("pub(crate)fn glued(", Some("glued")),
            ("pub(super) fn above(", Some("above")),
            ("pub(self) fn mine(", Some("mine")),
            ("pub(in crate::parent) fn scoped(", Some("scoped")),
            ("pub(in crate::a::b) fn deep(", Some("deep")),
            ("pub async fn mixed(", Some("mixed")),
            ("pub(crate) const unsafe fn many(", Some("many")),
            ("unsafe extern \"C\" fn ffi(", Some("ffi")),
            ("pub unsafe extern \"C++\" fn ffi_pub(", Some("ffi_pub")),
            ("fn generic<T>(", Some("generic")),
            ("fn generic<T>(\n", Some("generic")),
            ("pub(super) fn with_lifetime<'a>(", Some("with_lifetime")),
        ];
        for (line, want) in cases {
            assert_eq!(fn_def_name(line).as_deref(), want, "fn_def_name({line:?})");
        }
    }

    #[test]
    fn fn_non_definitions_reject() {
        let lines = [
            "",
            "// fn commented(",
            "/// fn documented(",
            "#[test]",
            "fn $macro_fragment(",
            "let f: fn(u8);",
            "publisher_fn(",
            "pub fn_no_space(",
            "fn bare_name",
            "fn trailing_garbage!",
            "pub(in unbalanced fn broken(",
            "call_site(\"fn \");",
            "    subject.starts_with(\"fn \")",
        ];
        for line in lines {
            assert_eq!(fn_def_name(line), None, "fn_def_name({line:?})");
        }
    }

    #[test]
    fn mod_forms_parse() {
        let cases = [
            ("mod inline {", Some("inline")),
            ("pub(crate) mod tests;", Some("tests")),
            ("pub(super) mod above;", Some("above")),
            ("pub(self) mod mine {", Some("mine")),
            ("pub(in crate::parent) mod scoped;", Some("scoped")),
            ("    mod indented {", Some("indented")),
            ("mod bare", Some("bare")),
        ];
        for (line, want) in cases {
            assert_eq!(
                mod_def_name(line).as_deref(),
                want,
                "mod_def_name({line:?})"
            );
        }
    }

    #[test]
    fn mod_non_definitions_reject() {
        for line in [
            "",
            "// mod commented {",
            "modeller::run();",
            "pub modern_fn(",
            "fn not_a_mod(",
            "use crate::parent::mod;",
        ] {
            assert_eq!(mod_def_name(line), None, "mod_def_name({line:?})");
        }
    }

    /// The B-1 false pass, killed: a settling plain `fn` above a
    /// `pub(super) fn` holding an unsettled scan. The old fixed
    /// 3-prefix walker attributes the scan to the plain fn, whose
    /// window holds a settle token, so the unsettled scan passes.
    /// The parser attributes it to the `pub(super) fn`, whose
    /// window holds no settle token, so the scan is flagged.
    #[test]
    fn enclosing_fn_sees_through_pub_super() {
        fn old_prefix_walker(lines: &[&str], site: usize) -> (String, usize) {
            for index in (0..site).rev() {
                let trimmed = lines[index].trim_start();
                for prefix in ["pub(crate) fn ", "pub fn ", "fn "] {
                    if let Some(rest) = trimmed.strip_prefix(prefix) {
                        let name: String = rest.split(['(', '<']).next().unwrap_or_default().into();
                        return (name, index);
                    }
                }
            }
            (String::new(), 0)
        }
        let lines = [
            "fn plain_settling() {",
            "    settled_gaps_for_test();",
            "}",
            "pub(super) fn routed_scan() {",
            "    if x == \"semantic calls unrouted\" {}",
            "}",
        ];
        let site = 4;
        let (old_name, old_start) = old_prefix_walker(&lines, site);
        assert_eq!((old_name.as_str(), old_start), ("plain_settling", 0));
        assert!(
            lines[old_start..=site]
                .join("\n")
                .contains("settled_gaps_for_test"),
            "the old window holds a settle token: false pass"
        );
        let (name, start) = enclosing_fn(&lines, site);
        assert_eq!((name.as_str(), start), ("routed_scan", 3));
        assert!(
            !lines[start..=site]
                .join("\n")
                .contains("settled_gaps_for_test"),
            "the parsed window holds no settle token: flagged"
        );
    }

    #[test]
    fn enclosing_fn_reports_no_definition() {
        let lines = ["use super::*;", "const X: u32 = 1;"];
        assert_eq!(enclosing_fn(&lines, 2), (String::new(), 0));
    }

    /// Tail sweeps locate the tests module in inline or split form:
    /// `mod tests` opens with `{` before the move and declares with
    /// `;` after it, at any visibility and in either declaration
    /// spelling (two-line, or the mover's canonical one-line form).
    /// Every spelling must match so a moved tail is still found; a
    /// non-gated `mod tests` never matches.
    #[test]
    fn tests_opener_found_in_inline_and_split_form() {
        use super::tests_opener_at;
        // Each spelling with its gate directly above.
        let gated = ["#[cfg(test)]"];
        for decl in [
            "mod tests {",
            "pub(crate) mod tests {",
            "mod tests;",
            "pub(crate) mod tests;",
            "pub(super) mod tests;",
            "    mod tests {",
            "    pub(crate) mod tests;",
            // A bare `mod tests` with no terminator still counts: tails
            // fail closed on partial declarations.
            "mod tests",
        ] {
            let lines: Vec<&str> = gated.iter().copied().chain([decl]).collect();
            assert!(tests_opener_at(&lines, 1), "opener {decl:?}");
        }
        // The mover's canonical one-line declaration, with and without
        // an explicit path, with and without indentation.
        for decl in [
            "#[cfg(test)] mod tests;",
            "#[cfg(test)] #[path = \"tests.rs\"] mod tests;",
            "#[cfg(test)] #[path = \"foo/tests.rs\"] mod tests;",
            "    #[cfg(test)] #[path = \"tests.rs\"] mod tests;",
            "#[cfg(test)] pub(crate) mod tests;",
        ] {
            assert!(tests_opener_at(&[decl], 0), "one-line {decl:?}");
        }
        // A bracket inside an attribute string never closes it.
        assert!(tests_opener_at(
            &["#[doc = \"a]b\"] #[cfg(test)] mod tests;"],
            0
        ));
        // The gate may stand up to 5 lines above the declaration.
        let far = [
            "#[cfg(test)]",
            "",
            "// split decl",
            "#[path = \"tests.rs\"]",
            "",
            "mod tests;",
        ];
        assert!(tests_opener_at(&far, 5));
        let too_far = ["#[cfg(test)]", "", "", "", "", "", "mod tests;"];
        assert!(!tests_opener_at(&too_far, 6));
        // Non-openers: wrong name, wrong shape, missing gate, and the
        // gate line on its own.
        for (lines, index) in [
            (vec!["#[cfg(test)]", "mod other;"], 1),
            (vec!["#[cfg(test)]", "fn tests("], 1),
            (vec!["#[cfg(test)]", ""], 1),
            (vec!["mod tests {", "fn f() {}"], 0),
            (vec!["mod tests;"], 0),
            (vec!["#[cfg(test)]"], 0),
            (vec!["#[cfg(test)] mod other;"], 0),
        ] {
            assert!(!tests_opener_at(&lines, index), "non-opener {lines:?}");
        }
        // Out of range never matches.
        assert!(!tests_opener_at(&["mod tests;"], 1));
        // End to end over a split root: the first tests decl is found.
        let root = [
            "fn production() {}",
            "#[cfg(test)]",
            "pub(crate) mod tests;",
            "fn unreachable() {}",
        ];
        let open = (0..root.len())
            .find(|index| tests_opener_at(&root, *index))
            .expect("split opener found");
        assert_eq!(open, 2);
        // End to end over a one-line root.
        let root = [
            "fn production() {}",
            "#[cfg(test)] #[path = \"tests.rs\"] mod tests;",
            "fn unreachable() {}",
        ];
        let open = (0..root.len())
            .find(|index| tests_opener_at(&root, *index))
            .expect("one-line opener found");
        assert_eq!(open, 1);
    }

    /// Tail sweeps anchor at column zero: an indented definition sits
    /// inside a test module and must not match, while every visibility
    /// form at column zero must (a `pub(super) fn` tail would otherwise
    /// slip past the "no production follows the tests" check).
    #[test]
    fn col0_forms_parse_and_indented_reject() {
        for (line, want) in [
            ("fn top(", Some("top")),
            ("pub(super) fn tail(", Some("tail")),
            ("pub(in crate::x) fn scoped(", Some("scoped")),
            ("pub mod sibling;", Some("sibling")),
            ("pub(super) mod above;", Some("above")),
        ] {
            let got = fn_def_name_col0(line).or_else(|| mod_def_name_col0(line));
            assert_eq!(got.as_deref(), want, "col0({line:?})");
        }
        for line in [
            "    fn indented(",
            "\tpub(super) fn tabbed(",
            "    mod nested {",
            "",
            "// fn commented(",
        ] {
            assert_eq!(fn_def_name_col0(line), None, "fn col0({line:?})");
            assert_eq!(mod_def_name_col0(line), None, "mod col0({line:?})");
        }
    }
}
