//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Lexical counted-map confinement.
//!
//! This module is deliberately not a semantic analysis. The Rust taint and
//! atomicity walkers were retired because a walker over arbitrary Rust can
//! always be outflanked. What remains is a lexical, fail-closed confinement
//! check over every `.rs` file under `crates/ebpf/src`:
//!
//! - mention rule: a counted-map ident ([`super::mention::COUNTED_MAPS`])
//!   may appear only in the files of [`COUNTED_FILE_ALLOWLIST`] (exact
//!   paths, each with a one-line reason). A mention anywhere else refuses.
//! - structure rules: `#[path]`, an `include!`/`include_str!`/
//!   `include_bytes!` macro, a `macro_rules!` whose tokens name a counted
//!   map, or a `#[cfg]`/`#[cfg_attr]` attached to or inside an allowlisted
//!   helper refuses unless the exact `(rule, file, detail)` triple is pinned
//!   in [`PINS`] with a one-line reason.
//!
//! The scan is token-based: comments and string literals never lex as
//! tokens, so prose can neither hide nor create a mention, and no source
//! span is whitespace-flattened before it is examined (the fix5 probe: a
//! flattened multi-line span let a line comment swallow a following grouped
//! import mention). Macro bodies are groups, so the walk recurses into them.
//!
//! The checker guarantees confinement, not semantics. That the counted
//! helpers actually count atomically is covered by the behavioural count
//! pins in [`super::counted`]/[`super::counted_bodies`] and the product
//! count tests, not by this module's shape rules.

use std::collections::BTreeMap;

use proc_macro2::{Delimiter, TokenStream, TokenTree};

/// One refusal, as a typed record: the rule that fired, where, and the
/// stable detail a pin matches.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Refusal {
    pub(crate) rule: &'static str,
    pub(crate) file: String,
    pub(crate) line: usize,
    pub(crate) detail: String,
}

impl Refusal {
    fn display(&self) -> String {
        format!(
            "{}:{}: {}: {}",
            self.file, self.line, self.rule, self.detail
        )
    }
}

/// Rule names. Stable strings: they are pin keys.
pub(crate) const RULE_MENTION: &str = "counted-mention";
pub(crate) const RULE_PATH: &str = "path-attribute";
pub(crate) const RULE_INCLUDE: &str = "include-macro";
pub(crate) const RULE_MACRO_RULES: &str = "macro-rules";
pub(crate) const RULE_CFG: &str = "cfg-in-helper";
pub(crate) const RULE_LEX: &str = "lex-error";

/// A pinned exception: the exact refusal it suppresses plus its reason.
/// Pins are exact triples, never prefixes or globs.
pub(crate) struct Pin {
    pub(crate) rule: &'static str,
    pub(crate) file: &'static str,
    pub(crate) detail: &'static str,
    pub(crate) reason: &'static str,
}

/// The structural exceptions reviewed into the tree. Empty today: the
/// crate has no `#[path]`, no include-family macro, no `macro_rules!`
/// naming a counted map and no `#[cfg]` in an allowlisted helper.
pub(crate) const PINS: &[Pin] = &[];

/// Files where counted-map idents may be mentioned, exactly. Every other
/// `.rs` file of the BPF crate must have zero mentions.
pub(crate) const COUNTED_FILE_ALLOWLIST: &[(&str, &str)] = &[
    (
        "crates/ebpf/src/inventory_info.rs",
        "defines the info maps and runs the counted info helpers",
    ),
    (
        "crates/ebpf/src/main.rs",
        "defines DISCOVERY and reserves from it in reserve_discovery",
    ),
];

/// The include-family macro names: each splices foreign text (or data) into
/// the crate, so the lexical file allowlist can no longer bound it.
const INCLUDE_MACROS: [&str; 3] = ["include", "include_str", "include_bytes"];

/// Short file name for helper records.
fn short(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn is_counted(name: &str) -> bool {
    super::mention::COUNTED_MAPS.contains(&name)
}

/// Normalized ident text: a raw identifier (`r#INFO_START`) names the
/// same item, so the `r#` prefix can never hide a match.
fn ident_text(ident: &proc_macro2::Ident) -> String {
    let text = ident.to_string();
    text.strip_prefix("r#").map(str::to_string).unwrap_or(text)
}

/// First ident of a group's token stream (attribute names).
fn first_ident(group: &proc_macro2::Group) -> Option<String> {
    match group.stream().into_iter().next() {
        Some(TokenTree::Ident(ident)) => Some(ident_text(&ident)),
        _ => None,
    }
}

/// True when a token stream names any counted map, at any group depth.
fn stream_mentions_counted(tokens: &TokenStream) -> bool {
    tokens.clone().into_iter().any(|tree| match tree {
        TokenTree::Ident(ident) => is_counted(&ident_text(&ident)),
        TokenTree::Group(group) => stream_mentions_counted(&group.stream()),
        TokenTree::Punct(_) | TokenTree::Literal(_) => false,
    })
}

struct Scan<'a> {
    file: &'a str,
    allowlisted: bool,
    helpers: Vec<String>,
    pins: &'a [Pin],
    out: Vec<Refusal>,
}

impl Scan<'_> {
    fn push(&mut self, rule: &'static str, line: usize, detail: String) {
        let pinned = self
            .pins
            .iter()
            .any(|pin| pin.rule == rule && pin.file == self.file && pin.detail == detail);
        if !pinned {
            self.out.push(Refusal {
                rule,
                file: self.file.to_string(),
                line,
                detail,
            });
        }
    }

    /// The bracket group of an attribute starting at `at` (`# [...]` or
    /// `#! [...]`), if any.
    fn attribute_group(tokens: &[TokenTree], at: usize) -> Option<&proc_macro2::Group> {
        let group_at = match tokens.get(at + 1) {
            Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Bracket => at + 1,
            Some(TokenTree::Punct(mark)) if mark.as_char() == '!' => at + 2,
            _ => return None,
        };
        match tokens.get(group_at) {
            Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Bracket => Some(group),
            _ => None,
        }
    }

    /// Check attributes preceding `fn <helper>` (through visibility and
    /// other modifiers, up to the previous item boundary): a `#[cfg]`
    /// there can delete the whole pinned helper.
    fn check_fn_attrs(&mut self, tokens: &[TokenTree], fn_index: usize, helper: &str) {
        let mut at = fn_index;
        while at > 0 {
            match &tokens[at - 1] {
                TokenTree::Punct(mark) if mark.as_char() == ';' => break,
                TokenTree::Group(group) if group.delimiter() == Delimiter::Brace => break,
                TokenTree::Group(group) if group.delimiter() == Delimiter::Bracket => {
                    let is_attr = at >= 2
                        && matches!(&tokens[at - 2], TokenTree::Punct(mark) if mark.as_char() == '#');
                    if !is_attr {
                        break;
                    }
                    if let Some(name) = first_ident(group)
                        && (name == "cfg" || name == "cfg_attr")
                    {
                        self.push(
                            RULE_CFG,
                            group.span().start().line,
                            format!("#[{name}] on helper {helper}"),
                        );
                    }
                    at -= 2;
                }
                _ => at -= 1,
            }
        }
    }

    fn check_macro_rules(&mut self, tokens: &[TokenTree], index: usize, line: usize) {
        let bang =
            matches!(tokens.get(index + 1), Some(TokenTree::Punct(mark)) if mark.as_char() == '!');
        let Some(TokenTree::Ident(name)) = tokens.get(index + 2) else {
            return;
        };
        let Some(TokenTree::Group(body)) = tokens.get(index + 3) else {
            return;
        };
        if bang && stream_mentions_counted(&body.stream()) {
            self.push(RULE_MACRO_RULES, line, format!("macro_rules! {name}"));
        }
    }

    fn walk(&mut self, tokens: &[TokenTree], helper: Option<&str>) {
        let mut pending: Option<String> = None;
        for (index, tree) in tokens.iter().enumerate() {
            match tree {
                TokenTree::Ident(ident) => {
                    let name = ident_text(ident);
                    let line = ident.span().start().line;
                    if is_counted(&name) && !self.allowlisted {
                        self.push(RULE_MENTION, line, name.clone());
                    }
                    if INCLUDE_MACROS.contains(&name.as_str())
                        && matches!(tokens.get(index + 1), Some(TokenTree::Punct(mark)) if mark.as_char() == '!')
                    {
                        self.push(RULE_INCLUDE, line, name.clone());
                    }
                    if name == "macro_rules" {
                        self.check_macro_rules(tokens, index, line);
                    }
                    if name == "fn"
                        && let Some(TokenTree::Ident(fn_name)) = tokens.get(index + 1)
                    {
                        let fn_name = fn_name.to_string();
                        if self.helpers.contains(&fn_name) {
                            self.check_fn_attrs(tokens, index, &fn_name);
                            pending = Some(fn_name);
                        }
                    }
                }
                TokenTree::Group(group) => {
                    let nested: Vec<TokenTree> = group.stream().into_iter().collect();
                    // The helper context covers the whole item: the
                    // signature groups as well as the body braces.
                    let context = if group.delimiter() == Delimiter::Brace {
                        pending.take()
                    } else {
                        pending.clone()
                    };
                    self.walk(&nested, context.as_deref().or(helper));
                }
                TokenTree::Punct(mark) if mark.as_char() == '#' => {
                    if let Some(group) = Self::attribute_group(tokens, index)
                        && let Some(name) = first_ident(group)
                    {
                        if name == "path" {
                            self.push(RULE_PATH, group.span().start().line, "#[path]".to_string());
                        }
                        if (name == "cfg" || name == "cfg_attr")
                            && let Some(helper) = pending.as_deref().or(helper)
                        {
                            self.push(
                                RULE_CFG,
                                group.span().start().line,
                                format!("#[{name}] in {helper}"),
                            );
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

/// Check one file's raw text. `helpers` holds this file's counted helper
/// names (from [`super::counted::COUNTED_HELPERS`]).
pub(crate) fn check_file(path: &str, text: &str, helpers: &[String], pins: &[Pin]) -> Vec<Refusal> {
    let allowlisted = COUNTED_FILE_ALLOWLIST
        .iter()
        .any(|(allowed, _)| *allowed == path);
    let tokens: TokenStream = match text.parse() {
        Ok(tokens) => tokens,
        Err(err) => {
            return vec![Refusal {
                rule: RULE_LEX,
                file: path.to_string(),
                line: err.span().start().line,
                detail: err.to_string(),
            }];
        }
    };
    let flat: Vec<TokenTree> = tokens.into_iter().collect();
    let mut scan = Scan {
        file: path,
        allowlisted,
        helpers: helpers.to_vec(),
        pins,
        out: Vec::new(),
    };
    scan.walk(&flat, None);
    scan.out
}

/// Every counted-ident mention in one file, as `(ident, line)`: the
/// allowlist's evidence, independent of the refusal verdict. Comments
/// and string literals contribute nothing (they are not idents).
pub(crate) fn file_mentions(text: &str) -> Vec<(String, usize)> {
    let Ok(tokens) = text.parse::<TokenStream>() else {
        return Vec::new();
    };
    fn walk(tokens: &TokenStream, out: &mut Vec<(String, usize)>) {
        for tree in tokens.clone() {
            match tree {
                TokenTree::Ident(ident) => {
                    let name = ident_text(&ident);
                    if is_counted(&name) {
                        out.push((name, ident.span().start().line));
                    }
                }
                TokenTree::Group(group) => walk(&group.stream(), out),
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    walk(&tokens, &mut out);
    out
}

/// Check every file (path -> raw text) with the given pins.
pub(crate) fn check_sources(files: &BTreeMap<String, String>, pins: &[Pin]) -> Vec<Refusal> {
    let mut out = Vec::new();
    for (path, text) in files {
        let helper_rows: Vec<String> = super::counted::COUNTED_HELPERS
            .iter()
            .filter(|(file, _)| *file == short(path))
            .map(|(_, func)| func.to_string())
            .collect();
        out.extend(check_file(path, text, &helper_rows, pins));
    }
    out.sort();
    out
}

// ---------------------------------------------------------------------------
// RED controls: one per refusal rule, over the production checker.
// ---------------------------------------------------------------------------

/// Run the checker over synthetic `(path, text)` files.
fn scan(files: &[(&str, &str)]) -> Vec<Refusal> {
    scan_with(files, PINS)
}

fn scan_with(files: &[(&str, &str)], pins: &[Pin]) -> Vec<Refusal> {
    let map: BTreeMap<String, String> = files
        .iter()
        .map(|(path, text)| (path.to_string(), text.to_string()))
        .collect();
    check_sources(&map, pins)
}

/// Exactly one refusal, of the given rule and detail.
fn assert_one(refusals: &[Refusal], rule: &str, detail: &str) {
    assert_eq!(refusals.len(), 1, "exactly one refusal: {refusals:#?}");
    assert_eq!(refusals[0].rule, rule, "rule: {refusals:#?}");
    assert_eq!(refusals[0].detail, detail, "detail: {refusals:#?}");
}

const ROGUE: &str = "crates/ebpf/src/rogue.rs";
const INFO_RS: &str = "crates/ebpf/src/inventory_info.rs";
const MAIN_RS: &str = "crates/ebpf/src/main.rs";

#[test]
fn red_mention_outside_allowlist() {
    let refusals = scan(&[(ROGUE, "fn f() { let _ = INFO_START; }\n")]);
    assert_one(&refusals, RULE_MENTION, "INFO_START");
}

#[test]
fn red_every_mention_recorded() {
    // No dedupe: two mentions are two refusals, so a first-hit-only
    // scan cannot pass.
    let refusals = scan(&[(ROGUE, "fn f() { let _ = INFO_START; let _ = INFO_LIVE; }\n")]);
    assert_eq!(refusals.len(), 2, "both mentions: {refusals:#?}");
}

#[test]
fn red_comment_does_not_hide_mention() {
    // The fix5 probe: a grouped import whose first line is a comment.
    // A span flattened before it is tokenized would swallow the
    // mention inside the comment.
    let text = "use crate::inventory_info::{\n    // in-flight stash\n    INFO_START as S,\n};\n";
    let refusals = scan(&[(ROGUE, text)]);
    assert_one(&refusals, RULE_MENTION, "INFO_START");
}

#[test]
fn red_mention_in_macro_body() {
    // Macro bodies are groups: the walk recurses, so an ident in a
    // macro invocation is still a mention.
    let refusals = scan(&[(ROGUE, "fn f() { m!(INFO_LIVE); }\n")]);
    assert_one(&refusals, RULE_MENTION, "INFO_LIVE");
}

#[test]
fn green_comments_and_strings_are_not_mentions() {
    // Comments and string literals never lex as idents: neither a
    // hidden nor a fabricated mention.
    let text = "// INFO_START\nfn f() {\n    let _ = \"INFO_LIVE\";\n    let _ = r#\"DISCOVERY\"#;\n    let _ = 'I';\n}\n";
    let refusals = scan(&[(ROGUE, text)]);
    assert!(refusals.is_empty(), "prose is not a mention: {refusals:#?}");
}

#[test]
fn green_counted_prefix_is_not_a_mention() {
    // Exact ident equality: a longer ident with a counted prefix is a
    // different map/cell, never a mention of the counted one.
    let text = "fn f() {\n    let _ = INFO_EVIDENCE_INSERT_FAILURES;\n    let _ = INVENTORY_INFO_BYTES;\n    let _ = DISCOVERY_BYTES;\n}\n";
    let refusals = scan(&[(ROGUE, text)]);
    assert!(
        refusals.is_empty(),
        "prefix is not the ident: {refusals:#?}"
    );
}

#[test]
fn green_allowlisted_file_mentions() {
    let refusals = scan(&[(INFO_RS, "fn f() { let _ = INFO_START; }\n")]);
    assert!(refusals.is_empty(), "allowlisted file: {refusals:#?}");
}

#[test]
fn red_path_attribute_refused() {
    let refusals = scan(&[(ROGUE, "#[path = \"evil.rs\"]\nmod m;\n")]);
    assert_one(&refusals, RULE_PATH, "#[path]");
}

#[test]
fn red_raw_ident_mention() {
    // A raw identifier names the same static: `r#INFO_START` is a
    // mention, not a spelling that hides.
    let refusals = scan(&[(ROGUE, "fn f() { let _ = r#INFO_START; }\n")]);
    assert_one(&refusals, RULE_MENTION, "INFO_START");
}

#[test]
fn red_cfg_on_helper_param_refused() {
    // A cfg on a formal parameter can delete an argument: the helper
    // context covers the signature groups, not only the body.
    let text = "fn stash_info_counted(#[cfg(any())] key: StartKey) {}\n";
    let refusals = scan(&[(INFO_RS, text)]);
    assert_one(&refusals, RULE_CFG, "#[cfg] in stash_info_counted");
}

#[test]
fn red_include_refused() {
    let refusals = scan(&[(ROGUE, "include!(\"generated.rs\");\n")]);
    assert_one(&refusals, RULE_INCLUDE, "include");
}

#[test]
fn red_include_family_refused() {
    // include_str!/include_bytes! are the same foreign-text channel
    // under another name, and a qualified spelling still names it.
    let refusals = scan(&[(
        ROGUE,
        "const A: &str = include_str!(\"a.txt\");\nconst B: &[u8] = core::include_bytes!(\"b.bin\");\n",
    )]);
    assert_eq!(refusals.len(), 2, "both include forms: {refusals:#?}");
    assert!(refusals.iter().all(|r| r.rule == RULE_INCLUDE));
    let details: Vec<&str> = refusals.iter().map(|r| r.detail.as_str()).collect();
    assert_eq!(details, ["include_str", "include_bytes"], "{refusals:#?}");
}

#[test]
fn red_macro_rules_naming_counted_map_refused() {
    // Rule (b) holds inside allowlisted files too: a macro template
    // that names a counted map can expand anywhere.
    let text = "macro_rules! bump {\n    () => { INFO_START.insert(&k, &v, 0); };\n}\n";
    let refusals = scan(&[(MAIN_RS, text)]);
    assert_one(&refusals, RULE_MACRO_RULES, "macro_rules! bump");
}

#[test]
fn green_macro_rules_unrelated() {
    let refusals = scan(&[(MAIN_RS, "macro_rules! m { () => { 1 }; }\n")]);
    assert!(refusals.is_empty(), "unrelated macro: {refusals:#?}");
}

#[test]
fn red_cfg_in_helper_refused() {
    let text = "fn stash_info_counted() {\n    #[cfg(any())]\n    bump_info_evidence(INFO_EVIDENCE_INSERT_FAILURES);\n}\n";
    let refusals = scan(&[(INFO_RS, text)]);
    assert_one(&refusals, RULE_CFG, "#[cfg] in stash_info_counted");
}

#[test]
fn red_cfg_attr_in_helper_refused() {
    let text =
        "fn reserve_discovery() {\n    #[cfg_attr(any(), allow(dead_code))]\n    let x = 1;\n}\n";
    let refusals = scan(&[(MAIN_RS, text)]);
    assert_one(&refusals, RULE_CFG, "#[cfg_attr] in reserve_discovery");
}

#[test]
fn red_inner_cfg_in_helper_refused() {
    // Inner attributes (`#![cfg]`) delete the rest of the block too.
    let text = "fn stash_info_counted() {\n    #![cfg(any())]\n    bump_info_evidence(INFO_EVIDENCE_INSERT_FAILURES);\n}\n";
    let refusals = scan(&[(INFO_RS, text)]);
    assert_one(&refusals, RULE_CFG, "#[cfg] in stash_info_counted");
}

#[test]
fn red_cfg_on_helper_item_refused() {
    // An attribute on the helper item itself deletes the whole pinned
    // body, so it refuses like an inner one.
    let text = "#[cfg(any())]\nfn stash_info_counted() {}\n";
    let refusals = scan(&[(INFO_RS, text)]);
    assert_one(&refusals, RULE_CFG, "#[cfg] on helper stash_info_counted");
}

#[test]
fn green_cfg_outside_helper() {
    // cfg legs are ordinary in the crate (emit_info_record has two):
    // only a cfg on an allowlisted helper is refused.
    let text = "#[cfg(feature = \"inventory-callers\")]\nfn other() {\n    #[cfg(not(feature = \"inventory-callers\"))]\n    let x = 1;\n}\n";
    let refusals = scan(&[(INFO_RS, text)]);
    assert!(refusals.is_empty(), "cfg outside helper: {refusals:#?}");
}

#[test]
fn green_pinned_exception() {
    // The exception mechanism: a pin with the exact triple suppresses,
    // a pin with a different file or detail does not.
    let files = [(ROGUE, "const A: &str = include_str!(\"a.txt\");\n")];
    let exact = Pin {
        rule: RULE_INCLUDE,
        file: ROGUE,
        detail: "include_str",
        reason: "red control pin",
    };
    let refusals = scan_with(&files, &[exact]);
    assert!(refusals.is_empty(), "exact pin suppresses: {refusals:#?}");
    let wrong_file = Pin {
        rule: RULE_INCLUDE,
        file: MAIN_RS,
        detail: "include_str",
        reason: "red control pin",
    };
    let refusals = scan_with(&files, &[wrong_file]);
    assert_one(&refusals, RULE_INCLUDE, "include_str");
    let wrong_detail = Pin {
        rule: RULE_INCLUDE,
        file: ROGUE,
        detail: "include",
        reason: "red control pin",
    };
    let refusals = scan_with(&files, &[wrong_detail]);
    assert_one(&refusals, RULE_INCLUDE, "include_str");
}

#[test]
fn red_lex_error_refused() {
    // Unlexable text is refused, never skipped.
    let refusals = scan(&[(ROGUE, "fn f( {\n")]);
    assert_eq!(refusals.len(), 1, "lex error: {refusals:#?}");
    assert_eq!(refusals[0].rule, RULE_LEX);
}

#[test]
fn allowlist_entries_justified() {
    for (path, reason) in COUNTED_FILE_ALLOWLIST {
        assert!(
            !reason.trim().is_empty(),
            "{path}: allowlist entry lost its reason"
        );
        assert!(!reason.contains('\n'), "{path}: reason must be one line");
        assert_eq!(
            COUNTED_FILE_ALLOWLIST
                .iter()
                .filter(|(other, _)| other == path)
                .count(),
            1,
            "{path}: duplicate allowlist entry"
        );
    }
    for pin in PINS {
        assert!(!pin.reason.trim().is_empty(), "pin lost its reason");
        assert!(!pin.reason.contains('\n'), "pin reason must be one line");
    }
}

#[test]
fn counted_maps_confined() {
    // Today's tree: every file scanned, every allowlist path present,
    // zero refusals.
    let root = super::repo_root();
    let files = super::scope::all_bpf_sources(&root);
    for (path, _) in COUNTED_FILE_ALLOWLIST {
        assert!(
            files.contains_key(*path),
            "stale allowlist entry: {path} is not a BPF source"
        );
    }
    let refusals = check_sources(&files, PINS);
    let rendered: Vec<String> = refusals.iter().map(Refusal::display).collect();
    assert!(
        refusals.is_empty(),
        "counted-map confinement refusals:\n  {}",
        rendered.join("\n  ")
    );
    // Non-vacuity on the real tree: the allowlisted files do carry
    // counted mentions (the file allowlist is exercised, not merely
    // unmatched), and no other file mentions a counted map.
    let info = file_mentions(files.get(INFO_RS).expect("inventory_info.rs in scope"));
    assert!(
        info.iter().any(|(ident, _)| ident == "INFO_START")
            && info.iter().any(|(ident, _)| ident == "INFO"),
        "counted mentions missing from inventory_info.rs: {info:?}"
    );
    let main = file_mentions(files.get(MAIN_RS).expect("main.rs in scope"));
    assert!(
        main.iter().any(|(ident, _)| ident == "DISCOVERY"),
        "DISCOVERY mentions missing from main.rs: {main:?}"
    );
    for (path, text) in &files {
        if COUNTED_FILE_ALLOWLIST
            .iter()
            .any(|(allowed, _)| allowed == path)
        {
            continue;
        }
        let mentions = file_mentions(text);
        assert!(
            mentions.is_empty(),
            "{path}: mention outside allowlist: {mentions:?}"
        );
    }
}
