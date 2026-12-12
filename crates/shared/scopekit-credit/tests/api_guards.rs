//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Structural guards: properties that must hold by construction and
//! cannot be pinned by behavior alone (absence of `Clone`, manual
//! bounded `Debug`). Each guard fails if the forbidden shape returns,
//! so it kills the corresponding mutant (see MUTATION.md).

use std::path::PathBuf;

fn src_file(name: &str) -> String {
    // Runtime (not compile-time) manifest dir: remote-built test
    // binaries run here with `CARGO_MANIFEST_DIR` set to this package.
    let path = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap())
        .join("src")
        .join(name);
    std::fs::read_to_string(&path).expect("crate source present")
}

/// Derive tokens on `#[derive(...)]` lines only (doc comments often name
/// the forbidden traits while forbidding them).
fn derives_in(window: &[&str]) -> String {
    window
        .iter()
        .filter(|line| line.trim_start().starts_with("#[derive"))
        .copied()
        .collect::<Vec<_>>()
        .join(",")
}

/// Source lines above the struct declaration (`struct Metered<` etc.).
fn window_above<'a>(lines: &'a [&'a str], number: usize) -> &'a [&'a str] {
    &lines[number.saturating_sub(6)..number]
}

/// Crate root (the package dir) for file-enumerating guards.
fn crate_root() -> PathBuf {
    PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap())
}

/// The committed oracle capture agrees with the committed corpora: runs
/// the real merge script in `--check` mode so the corpus cannot drift
/// silently from its oracle. Building this workspace already requires
/// `python3` (dependency preparation), so the test requires it too.
#[test]
fn oracle_merge_check_is_clean() {
    let root = crate_root();
    let output = std::process::Command::new("python3")
        .args([
            "-I",
            root.join("scripts/merge_oracle.py").to_str().unwrap(),
            "--check",
            root.join("tests/corpus/oracle.txt").to_str().unwrap(),
        ])
        .output()
        .expect("python3 runs the merge script");
    assert!(
        output.status.success(),
        "merge --check failed:\n{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

/// Every in-scope file (tracked `.rs`/`.py`/`.md`, mirroring the
/// artifact license contract's scope for this crate) carries its exact
/// SPDX header line. This is the negative control for the license
/// class: break any header and this test names the file.
#[test]
fn spdx_headers_cover_every_crate_source_file() {
    fn walk(dir: &PathBuf, out: &mut Vec<PathBuf>) {
        let entries = std::fs::read_dir(dir).expect("crate dir readable");
        for entry in entries {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                // `target/` never lives here, but never scan build output.
                if path.file_name().is_some_and(|name| name != "target") {
                    walk(&path, out);
                }
            } else {
                out.push(path);
            }
        }
    }
    let mut files = Vec::new();
    walk(&crate_root(), &mut files);
    let mut checked = 0;
    for path in &files {
        let name = path.to_string_lossy().into_owned();
        let expected = if name.ends_with(".rs") {
            Some("//! SPDX-License-Identifier: GPL-3.0-or-later")
        } else if name.ends_with(".py") {
            Some("# SPDX-License-Identifier: GPL-3.0-or-later")
        } else if name.ends_with(".md") {
            Some("<!-- SPDX-License-Identifier: GPL-3.0-or-later -->")
        } else {
            None
        };
        let Some(expected) = expected else { continue };
        checked += 1;
        let text = std::fs::read_to_string(path).expect("source readable");
        let mut lines = text.lines();
        let mut first = lines.next().unwrap_or("");
        if name.ends_with(".py") && first.starts_with("#!") {
            first = lines.next().unwrap_or("");
        }
        assert_eq!(
            first,
            expected,
            "{} must start with exactly `{expected}`",
            path.display()
        );
    }
    assert!(
        checked >= 30,
        "guard must cover the whole crate (checked {checked} files)"
    );
}

/// `Metered` must never implement `Clone`: cloning a table copies every
/// entry with no credit. `Clone` appears in `metered.rs` only in trait
/// bounds (`K: Clone` for cursors) and `key.clone()` calls, never in a
/// derive or impl for `Metered` itself.
#[test]
fn metered_has_no_clone() {
    let source = src_file("metered.rs");
    let lines: Vec<&str> = source.lines().collect();
    for (number, line) in lines.iter().enumerate() {
        let code = line.split("//").next().unwrap_or("");
        if line.contains("struct Metered<") {
            assert!(
                !derives_in(window_above(&lines, number)).contains("Clone"),
                "Metered must not derive Clone (whole-table copy without credit)"
            );
        }
        assert!(
            !code.contains("impl") || !code.contains("Clone for Metered"),
            "metered.rs:{} implements Clone for Metered: {line}",
            number + 1
        );
    }
}

/// `Credit` and `IoPermit` must never implement `Clone` (or `Copy`): an
/// allowance or a paid permit cannot be duplicated; the only deliberate
/// copy is `Credit::snapshot`.
#[test]
fn credit_and_permit_have_no_clone_or_copy() {
    let source = src_file("credit.rs");
    let lines: Vec<&str> = source.lines().collect();
    for (number, line) in lines.iter().enumerate() {
        let code = line.split("//").next().unwrap_or("");
        if line.contains("struct Credit<") || line.contains("struct IoPermit<") {
            let derives = derives_in(window_above(&lines, number));
            assert!(
                !derives.contains("Clone") && !derives.contains("Copy"),
                "Credit/IoPermit must not derive Clone/Copy (duplicated allowance)"
            );
        }
        assert!(
            !code.contains("Clone for Credit")
                && !code.contains("Clone for IoPermit")
                && !code.contains("Copy for Credit")
                && !code.contains("Copy for IoPermit"),
            "credit.rs:{} implements Clone/Copy: {line}",
            number + 1
        );
    }
}

/// `Metered` and `Credit` debug through manual bounded impls, never a
/// derived entry dump.
#[test]
fn debug_is_manual_and_bounded() {
    let metered = src_file("metered.rs");
    assert!(
        metered.contains("impl<C: Table> std::fmt::Debug for Metered<C>"),
        "Metered keeps its manual bounded Debug"
    );
    let lines: Vec<&str> = metered.lines().collect();
    for (number, line) in lines.iter().enumerate() {
        if line.contains("struct Metered<") {
            assert!(
                !derives_in(window_above(&lines, number)).contains("Debug"),
                "Metered must not derive Debug (entries would print for free)"
            );
        }
    }
    let credit = src_file("credit.rs");
    assert!(
        credit.contains("impl<C: Clock> std::fmt::Debug for Credit<C>"),
        "Credit keeps its manual Debug"
    );
}

/// Every `retain` requires `MemoryOnly` values: drops free in place,
/// so a table holding descriptors must close them through explicit
/// permit-charged loops instead of silently dropping them in a sweep.
#[test]
fn retains_require_memory_only_values() {
    let source = src_file("metered.rs");
    let lines: Vec<&str> = source.lines().collect();
    let mut retains = 0;
    for (number, line) in lines.iter().enumerate() {
        if line.contains("pub fn retain") {
            retains += 1;
            let signature = lines[number..number + 12.min(lines.len() - number)].join("\n");
            assert!(
                signature.contains("MemoryOnly"),
                "metered.rs:{} retain without a MemoryOnly bound drops unchecked values",
                number + 1
            );
        }
    }
    assert_eq!(
        retains, 4,
        "four retains carry the bound (BTree x2, Vec, VecDeque)"
    );
}

/// The site enums are closed lists: `PostDebitSite`, `UnpacedReason`
/// and `DebtSite` name every row, and the count test pins each list's
/// length, so the wave-3 census can only shrink them. Reopening one
/// with `#[non_exhaustive]` would let a row be added without updating
/// the exhaustive matches in the count test.
#[test]
fn site_enums_are_closed() {
    let source = src_file("sites.rs");
    for (number, line) in source.lines().enumerate() {
        let code = line.split("//").next().unwrap_or("");
        assert!(
            !code.contains("non_exhaustive"),
            "sites.rs:{} reopens a site enum: {line}",
            number + 1
        );
    }
    for name in ["PostDebitSite", "UnpacedReason", "DebtSite"] {
        assert!(
            source.contains(&format!("pub enum {name}")),
            "the {name} site enum is missing"
        );
    }
}

/// The hot credit primitives carry `#[inline]`: they run once per
/// unit of paced work on the observer's main loop. (Constructors run
/// once per credit, not per unit, so they need none.) The check is the
/// attribute line itself — exactly `#[inline]` on the non-comment line
/// directly above the definition — never a substring of a comment
/// window, so a doc comment mentioning `#[inline]` cannot green a
/// missing attribute.
#[test]
fn hot_primitives_are_inline() {
    let source = src_file("credit.rs");
    let lines: Vec<&str> = source.lines().collect();
    for name in [
        "try_unit",
        "try_units",
        "io",
        "available",
        "within_deadline",
        "spend_after",
        "spent",
        "remaining",
        "deadline",
    ] {
        let number = lines
            .iter()
            .position(|line| {
                let trimmed = line.trim_start();
                (trimmed.starts_with("pub fn ") || trimmed.starts_with("fn "))
                    && trimmed.contains(&format!("fn {name}("))
            })
            .unwrap_or_else(|| panic!("credit.rs has no fn {name}"));
        assert!(
            number >= 1,
            "credit.rs fn {name} has no line above it to hold the attribute"
        );
        assert_eq!(
            lines[number - 1].trim(),
            "#[inline]",
            "credit.rs fn {name} lost its #[inline] attribute above the definition",
        );
    }
}

/// One lexical token with its line number. Comments, string and char
/// literals never become tokens, so a shape check over these tokens
/// cannot be fooled by prose the way a substring check can.
#[derive(Debug, Clone)]
struct Tok {
    text: String,
    line: usize,
}

/// Lex `source` into tokens. Handles line comments, nested block
/// comments, plain/byte/raw strings and chars-vs-lifetimes; anything
/// else ASCII-alphanumeric glues into words, every other char is its
/// own token. Panic-free on non-ASCII input (UTF-8-aware slicing).
fn tokenize(source: &str) -> Vec<Tok> {
    fn is_raw_open(bytes: &[u8], at: usize) -> bool {
        // `at` is the `r` of a possible raw string.
        let mut j = at + 1;
        while bytes.get(j) == Some(&b'#') {
            j += 1;
        }
        bytes.get(j) == Some(&b'"')
    }
    let bytes = source.as_bytes();
    let mut toks = Vec::new();
    let mut i = 0usize;
    let mut line = 1usize;
    while i < bytes.len() {
        let c = bytes[i];
        if c == b'\n' {
            line += 1;
            i += 1;
        } else if c.is_ascii_whitespace() {
            i += 1;
        } else if c == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if c == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let mut depth = 0usize;
            while i < bytes.len() {
                if bytes[i] == b'\n' {
                    line += 1;
                }
                if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
        } else if c == b'"' || (c == b'b' && bytes.get(i + 1) == Some(&b'"')) {
            if c == b'b' {
                i += 1;
            }
            i += 1;
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\n' {
                    line += 1;
                }
                if bytes[i] == b'\\' {
                    i += 1;
                }
                i += 1;
            }
            i += 1;
        } else if (c == b'r' || (c == b'b' && bytes.get(i + 1) == Some(&b'r')))
            && is_raw_open(bytes, if c == b'b' { i + 1 } else { i })
        {
            let start = if c == b'b' { i + 1 } else { i };
            let mut hashes = 0usize;
            let mut j = start + 1;
            while bytes.get(j) == Some(&b'#') {
                hashes += 1;
                j += 1;
            }
            j += 1; // opening quote
            let closer: Vec<u8> = std::iter::once(b'"')
                .chain(std::iter::repeat_n(b'#', hashes))
                .collect();
            while j < bytes.len() && !bytes[j..].starts_with(&closer) {
                if bytes[j] == b'\n' {
                    line += 1;
                }
                j += 1;
            }
            i = j + closer.len();
        } else if c == b'\'' {
            let escaped = bytes.get(i + 1) == Some(&b'\\');
            let plain = bytes.get(i + 2) == Some(&b'\'');
            if escaped || plain {
                // Char literal: skip to the closing quote.
                i += 1;
                while i < bytes.len() && bytes[i] != b'\'' {
                    if bytes[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
                i += 1;
            } else {
                // Lifetime: quote plus word chars.
                let start = i;
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                toks.push(Tok {
                    text: source[start..i].to_string(),
                    line,
                });
            }
        } else if c.is_ascii_alphabetic() || c == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            toks.push(Tok {
                text: source[start..i].to_string(),
                line,
            });
        } else if c.is_ascii_digit() {
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
        } else {
            let ch = source[i..].chars().next().expect("char boundary");
            toks.push(Tok {
                text: ch.to_string(),
                line,
            });
            i += ch.len_utf8();
        }
    }
    toks
}

/// Which item owns a function: the classification drives every rule
/// below.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ctx {
    Metered,
    Visits,
    Paid,
    Table,
    Other,
    Free,
}

/// One function with its body tokens (empty for `;`-terminated
/// declarations).
struct Func {
    name: String,
    line: usize,
    is_pub: bool,
    ctx: Ctx,
    body: Vec<Tok>,
}

/// Index of the `}` balancing the `{` at `open`.
fn match_brace(toks: &[Tok], open: usize) -> usize {
    assert_eq!(toks[open].text, "{", "match_brace needs a brace");
    let mut depth = 0usize;
    for (k, tok) in toks.iter().enumerate().skip(open) {
        if tok.text == "{" {
            depth += 1;
        } else if tok.text == "}" {
            depth -= 1;
            if depth == 0 {
                return k;
            }
        }
    }
    panic!("unbalanced braces from line {}", toks[open].line);
}

/// Whether the `fn` at `at` carries a `pub` qualifier (plain or
/// parenthesized).
fn has_pub(toks: &[Tok], at: usize) -> bool {
    if at == 0 {
        return false;
    }
    if toks[at - 1].text == "pub" {
        return true;
    }
    if toks[at - 1].text != ")" {
        return false;
    }
    let mut depth = 0usize;
    let mut k = at - 1;
    loop {
        if toks[k].text == ")" {
            depth += 1;
        } else if toks[k].text == "(" {
            depth -= 1;
            if depth == 0 {
                return k >= 1 && toks[k - 1].text == "pub";
            }
        }
        if k == 0 {
            return false;
        }
        k -= 1;
    }
}

/// Parse the `fn` at `toks[at]`; returns the first index past the item.
fn parse_fn(toks: &[Tok], at: usize, ctx: Ctx, out: &mut Vec<Func>) -> usize {
    assert_eq!(toks[at].text, "fn", "parse_fn needs fn");
    let is_pub = has_pub(toks, at);
    let name = toks[at + 1].text.clone();
    let line = toks[at].line;
    // The signature ends at the first { or ; outside parens/brackets
    // (array lengths hold semicolons; signatures hold no braces).
    let mut parens = 0usize;
    let mut squares = 0usize;
    let mut j = at + 2;
    loop {
        match toks[j].text.as_str() {
            "(" => parens += 1,
            ")" => parens -= 1,
            "[" => squares += 1,
            "]" => squares -= 1,
            "{" if parens == 0 && squares == 0 => {
                let end = match_brace(toks, j);
                out.push(Func {
                    name,
                    line,
                    is_pub,
                    ctx,
                    body: toks[j + 1..end].to_vec(),
                });
                return end + 1;
            }
            ";" if parens == 0 && squares == 0 => {
                out.push(Func {
                    name,
                    line,
                    is_pub,
                    ctx,
                    body: Vec::new(),
                });
                return j + 1;
            }
            _ => {}
        }
        j += 1;
    }
}

fn classify_impl(header: &[Tok]) -> Ctx {
    let words: Vec<&str> = header.iter().map(|t| t.text.as_str()).collect();
    if words.contains(&"Metered") {
        Ctx::Metered
    } else if words.contains(&"Visits") {
        Ctx::Visits
    } else if words.contains(&"Paid") {
        Ctx::Paid
    } else if words.contains(&"Table") {
        Ctx::Table
    } else {
        Ctx::Other
    }
}

/// Collect every function outside the tests module with its owning
/// context. `mod tests` is skipped whole (balanced braces).
fn collect_funcs(toks: &[Tok]) -> Vec<Func> {
    fn fns_in(slice: &[Tok], ctx: Ctx, out: &mut Vec<Func>) {
        let mut k = 0usize;
        let mut depth = 1usize;
        while k < slice.len() {
            if slice[k].text == "{" {
                depth += 1;
            } else if slice[k].text == "}" {
                depth -= 1;
            } else if slice[k].text == "fn" && depth == 1 {
                // parse_fn returns an index into `slice`; continue there.
                k = parse_fn(slice, k, ctx, out);
                continue;
            }
            k += 1;
        }
    }
    let mut funcs = Vec::new();
    let mut i = 0usize;
    while i < toks.len() {
        if toks[i].text == "impl" || toks[i].text == "trait" {
            let is_impl = toks[i].text == "impl";
            let mut j = i + 1;
            while toks[j].text != "{" {
                j += 1;
            }
            let ctx = if is_impl {
                classify_impl(&toks[i + 1..j])
            } else {
                Ctx::Other
            };
            let end = match_brace(toks, j);
            fns_in(&toks[j + 1..end], ctx, &mut funcs);
            i = end + 1;
        } else if toks[i].text == "mod" && toks.get(i + 1).is_some_and(|t| t.text == "tests") {
            let mut j = i + 2;
            while toks[j].text != "{" {
                j += 1;
            }
            i = match_brace(toks, j) + 1;
        } else if toks[i].text == "fn" {
            i = parse_fn(toks, i, Ctx::Free, &mut funcs);
        } else {
            i += 1;
        }
    }
    funcs
}

/// Raw iteration spellings: constructing one without the visit driver
/// is the bypass.
const RAW_ITERS: [&str; 8] = [
    "scan_iter",
    "scan_iter_mut",
    "range",
    "iter",
    "iter_mut",
    "drain",
    "keys",
    "values",
];

/// `(line, spelling)` of every raw-iteration construction in `body`:
/// `.NAME(` method calls plus bare `NAME(` calls that are neither a
/// method call nor a `fn` declaration (catches UFCS/path forms).
fn raw_iter_uses(body: &[Tok]) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut k = 0usize;
    while k < body.len() {
        if body[k].text == "."
            && k + 2 < body.len()
            && body[k + 2].text == "("
            && RAW_ITERS.contains(&body[k + 1].text.as_str())
        {
            out.push((body[k + 1].line, format!(".{}(", body[k + 1].text)));
            k += 3;
            continue;
        }
        if k + 1 < body.len()
            && body[k + 1].text == "("
            && RAW_ITERS.contains(&body[k].text.as_str())
            && !(k >= 1 && (body[k - 1].text == "." || body[k - 1].text == "fn"))
        {
            out.push((body[k].line, format!("{}(", body[k].text)));
            k += 2;
            continue;
        }
        k += 1;
    }
    out
}

/// Every whole-table visit goes through the `Visits` driver: raw
/// container iteration is constructed only in its four constructors,
/// the hook fires exactly once (in `Visits::one`), every looping
/// function names the driver, and the `Metered` method set is pinned,
/// so a new whole-table method cannot scan the inner table unmetered.
#[test]
fn metered_visits_go_through_the_paid_helper() {
    let source = src_file("metered.rs");
    let toks = tokenize(&source);
    let funcs = collect_funcs(&toks);
    assert!(
        !funcs.is_empty(),
        "the structure scan found no functions to guard"
    );

    // R1: raw iteration is constructed only in the driver (Table impls
    // define it via .iter()/.iter_mut() and cannot grow: sealed trait,
    // and trait impls hold trait methods only).
    let mut choke: Vec<(usize, String)> = Vec::new();
    for f in &funcs {
        let uses = raw_iter_uses(&f.body);
        match f.ctx {
            Ctx::Metered | Ctx::Free | Ctx::Other | Ctx::Paid => {
                assert!(
                    uses.is_empty(),
                    "metered.rs:{} ({}): raw iteration outside the Visits driver: {uses:?}",
                    f.line,
                    f.name,
                );
            }
            Ctx::Table => {
                for (line, what) in &uses {
                    assert!(
                        what == ".iter(" || what == ".iter_mut(",
                        "metered.rs:{line} ({}): Table impl constructs {what}, not its own iterator",
                        f.name,
                    );
                }
            }
            Ctx::Visits => choke.extend(uses),
        }
    }
    let mut counts = std::collections::BTreeMap::new();
    for (_, what) in &choke {
        *counts.entry(what.clone()).or_insert(0usize) += 1;
    }
    assert_eq!(
        counts.get(".scan_iter(").copied().unwrap_or(0),
        1,
        "Visits::over must be the one .scan_iter( site: {counts:?}"
    );
    assert_eq!(
        counts.get(".scan_iter_mut(").copied().unwrap_or(0),
        1,
        "Visits::over_mut must be the one .scan_iter_mut( site: {counts:?}"
    );
    assert_eq!(
        counts.get(".range(").copied().unwrap_or(0),
        4,
        "the two range constructors must hold all four .range( sites: {counts:?}"
    );
    assert_eq!(
        choke.len(),
        6,
        "no other raw iteration inside the driver: {choke:?}"
    );

    // R2: the hook fires exactly once, in Visits::one.
    let mut fires = Vec::new();
    for f in &funcs {
        for w in f.body.windows(4) {
            if w[0].text == "test_hook"
                && w[1].text == ":"
                && w[2].text == ":"
                && w[3].text == "fire"
            {
                fires.push((f.name.clone(), f.ctx, w[0].line));
            }
        }
    }
    assert_eq!(
        fires.len(),
        1,
        "exactly one hook fire must exist (in Visits::one): {fires:?}"
    );
    assert!(
        fires[0].0 == "one" && fires[0].1 == Ctx::Visits,
        "the one fire must sit in Visits::one: {fires:?}"
    );

    // R3: any looping function drives through Visits (catches
    // hand-rolled index loops over the inner table too).
    for f in &funcs {
        if f.body.is_empty() {
            continue;
        }
        let loops = f
            .body
            .iter()
            .any(|t| t.text == "for" || t.text == "loop" || t.text == "while");
        if loops {
            assert!(
                f.body.iter().any(|t| t.text == "Visits"),
                "metered.rs:{} ({}): loop without the Visits driver",
                f.line,
                f.name,
            );
        }
    }

    // R4: the pinned method sets. A new Metered method is a deliberate
    // reviewed edit that updates this list.
    let mut metered: Vec<(bool, String)> = funcs
        .iter()
        .filter(|f| f.ctx == Ctx::Metered)
        .map(|f| (f.is_pub, f.name.clone()))
        .collect();
    metered.sort();
    let mut expected: Vec<(bool, String)> = Vec::new();
    for (name, times) in [
        ("clear_memory_only", 6),
        ("contains", 2),
        ("contains_key", 2),
        ("entry", 2),
        ("first", 4),
        ("get", 6),
        ("get_mut", 4),
        ("insert", 4),
        ("is_empty", 6),
        ("last", 2),
        ("len", 6),
        ("new", 1),
        ("pop", 1),
        ("pop_back", 1),
        ("pop_first", 2),
        ("pop_front", 1),
        ("push", 1),
        ("push_back", 1),
        ("push_front", 1),
        ("remove", 4),
        ("retain", 4),
        ("scan", 1),
        ("scan_mut", 1),
        ("walk", 1),
    ] {
        for _ in 0..times {
            expected.push((true, name.to_string()));
        }
    }
    expected.push((false, "default".to_string()));
    expected.push((false, "fmt".to_string()));
    expected.sort();
    assert_eq!(
        metered, expected,
        "the Metered method set changed; a new whole-table method needs review",
    );

    let mut visits: Vec<String> = funcs
        .iter()
        .filter(|f| f.ctx == Ctx::Visits)
        .map(|f| f.name.clone())
        .collect();
    visits.sort();
    assert_eq!(
        visits,
        ["btree_from", "new", "one", "over", "over_mut", "set_from"],
        "the Visits driver keeps exactly its six functions",
    );
    let mut paid: Vec<String> = funcs
        .iter()
        .filter(|f| f.ctx == Ctx::Paid)
        .map(|f| f.name.clone())
        .collect();
    paid.sort();
    assert_eq!(
        paid,
        ["exhausted", "next"],
        "the Paid adapter keeps exactly its two functions",
    );
}

/// The guard's own lexer is pinned: comments (nesting block ones),
/// strings and chars never produce tokens, and `pub(...)` qualifiers
/// read as public. A bug here is a false green in the guard above.
#[test]
fn guard_tokenizer_ignores_prose_and_reads_qualifiers() {
    let tricky = "/* for ( scan_iter( \" /* nested { */ */ // range(\n\
         \"for scan_iter( range( while\" 'x' '\\n' r#\"loop keys(\"#\n\
         pub(crate) fn evil() { for x in y {} }\n";
    let toks = tokenize(tricky);
    let words: Vec<&str> = toks.iter().map(|t| t.text.as_str()).collect();
    assert_eq!(
        words.iter().filter(|w| **w == "for").count(),
        1,
        "only the real loop survives: {words:?}"
    );
    for forbidden in ["scan_iter", "range", "while", "loop", "keys"] {
        assert!(
            !words.contains(&forbidden),
            "prose token {forbidden} leaked: {words:?}"
        );
    }
    let at = words.iter().position(|w| *w == "fn").expect("one fn");
    assert!(has_pub(&toks, at), "pub(crate) must read as public");
    let funcs = collect_funcs(&toks);
    assert_eq!(funcs.len(), 1);
    assert_eq!(funcs[0].name, "evil");
    assert!(funcs[0].is_pub);
    assert_eq!(
        raw_iter_uses(&funcs[0].body),
        vec![],
        "no iteration hides in the loop"
    );
}

/// Unordered containers offer no `retain`: without an order there is no
/// bounded resume position (CALLERS.md §9.11). The `HashMap`/`HashSet`
/// impl blocks must not grow one.
#[test]
fn hash_tables_have_no_retain() {
    let source = src_file("metered.rs");
    let mut current: &str = "";
    for (number, line) in source.lines().enumerate() {
        let code = line.split("//").next().unwrap_or("");
        if code.contains("impl<") && code.contains("Metered<") {
            current = if code.contains("HashMap") {
                "hashmap"
            } else if code.contains("HashSet") {
                "hashset"
            } else {
                "other"
            };
        }
        if (current == "hashmap" || current == "hashset") && code.contains("pub fn retain") {
            panic!(
                "metered.rs:{} adds retain to an unordered table: {line}",
                number + 1
            );
        }
    }
}
