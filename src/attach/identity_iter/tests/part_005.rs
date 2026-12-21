
/// Classify one `impl` header (the text after the `impl` keyword):
/// (counts-as-inherent-`AnchorMaps`, is-trait-impl-for-`AnchorMaps`).
/// Headers that defeat the strict parse fall back to a conservative
/// substring heuristic — never to silence.
fn classify_impl_header(rest: &str) -> (bool, bool) {
    let fallback = |rest: &str| {
        let head = rest.split('{').next().unwrap_or(rest);
        let head = &head[..head.len().min(300)];
        // Generic arguments are not the impl subject: `impl
        // Wrapper<AnchorMaps>` is an unrelated inherent block, so
        // blank balanced `<...>` spans before the substring
        // heuristic -- a name occurring only inside them reads as
        // neither. Unbalanced input keeps the loud heuristic.
        let mut spans = String::with_capacity(head.len());
        let mut depth = 0i32;
        let mut balanced = true;
        for ch in head.chars() {
            match ch {
                '<' => {
                    depth += 1;
                    spans.push(' ');
                }
                '>' if depth > 0 => {
                    depth -= 1;
                    spans.push(' ');
                }
                _ if depth > 0 => spans.push(' '),
                _ => spans.push(ch),
            }
        }
        if depth != 0 {
            balanced = false;
        }
        let head: &str = if balanced { &spans } else { head };
        if !contains_rust_word(head, "AnchorMaps") {
            return (false, false);
        }
        let before = head.split("AnchorMaps").next().unwrap_or("");
        // `for` ahead of the name reads as a trait impl; anything
        // else reads as an inherent block. Either fails the exact
        // counts loudly.
        let is_trait = contains_rust_word(before, "for");
        (!is_trait, is_trait)
    };
    let mut text = rest.trim_start();
    // Unstable `impl const Trait` (parsed defensively; stable code
    // has none).
    if let Some(tail) = strip_rust_word(text, "const") {
        text = tail.trim_start();
    }
    if text.starts_with('<') {
        let Some(tail) = skip_rust_generics(text) else {
            return fallback(rest);
        };
        text = tail.trim_start();
    }
    // Unstable negative impls (`impl !Send`).
    if let Some(tail) = text.strip_prefix('!') {
        text = tail.trim_start();
    }
    let Some((path, tail)) = read_rust_path(text) else {
        return fallback(rest);
    };
    let mut tail = tail.trim_start();
    // Generic trait arguments (`impl AsRef<OwnedFd> for AnchorMaps`):
    // skip one balanced `<…>` span after the trait path before
    // matching `for`, or the header misreads as inherent silence.
    if tail.starts_with('<') {
        let Some(after) = skip_rust_generics(tail) else {
            return fallback(rest);
        };
        tail = after.trim_start();
    }
    if let Some(tail) = strip_rust_word(tail, "for") {
        let tail = tail.trim_start();
        let Some((subject, _)) = read_rust_path(tail) else {
            return (false, true);
        };
        let last = subject.rsplit("::").next().unwrap_or(&subject);
        return (false, last == "AnchorMaps");
    }
    let last = path.rsplit("::").next().unwrap_or(&path);
    if last == "AnchorMaps" {
        return (true, false);
    }
    // A strict miss that still names whole-word `for` + `AnchorMaps`
    // defeated the shape above — fall back loudly, never to silence.
    fallback(rest)
}

/// Every `impl` block touching `AnchorMaps` in noise-blanked
/// production `code`: (byte offset of the `impl` keyword,
/// is-trait-impl). `unsafe`/`default` qualifiers ahead of `impl`
/// need no handling — the scan keys on the keyword itself.
fn anchor_impls(code: &str) -> Vec<(usize, bool)> {
    let bytes = code.as_bytes();
    let mut found = Vec::new();
    let mut index = 0;
    while index + 4 <= bytes.len() {
        let Some(rel) = code[index..].find("impl") else {
            break;
        };
        let at = index + rel;
        let prev_ok = at == 0 || !(bytes[at - 1].is_ascii_alphanumeric() || bytes[at - 1] == b'_');
        let next_ok = bytes
            .get(at + 4)
            .is_none_or(|b| !(b.is_ascii_alphanumeric() || *b == b'_'));
        if prev_ok && next_ok {
            let (inherent, is_trait) = classify_impl_header(&code[at + 4..]);
            found.push((at, inherent, is_trait));
        }
        index = at + 4;
    }
    found
        .into_iter()
        .filter_map(|(at, inherent, is_trait)| {
            if inherent || is_trait {
                Some((at, is_trait))
            } else {
                None
            }
        })
        .collect()
}

/// Fail loudly when noise-blanked audit input carries non-ASCII
/// bytes: the scanners below are ASCII-shape based (`trim_start`,
/// `split_whitespace`, `is_ascii_whitespace`), while `rustc`
/// accepts non-ASCII inter-token gaps (U+200E, U+0085) and
/// non-ASCII idents those tests cannot see -- so any non-ASCII in
/// the audited regions rejects instead of risking silence. Real
/// production code blanks to pure ASCII (its non-ASCII lives in
/// comments and strings), so this only bites smuggled spellings.
fn require_ascii_audit_input(text: &str, what: &str) -> Result<(), String> {
    if text.is_ascii() {
        return Ok(());
    }
    let (offset, found) = text
        .char_indices()
        .find(|(_, ch)| !ch.is_ascii())
        .expect("a non-ASCII char exists");
    Err(format!(
        "{what} must be ASCII after blanking: found {found:?} (U+{:04X}) at byte {offset}",
        u32::from(found)
    ))
}

/// Scan production code for `impl` blocks touching `AnchorMaps`:
/// (inherent-block count, any-trait-impl). Matches trait impls on
/// `for` + optional path + `AnchorMaps` (`for self::AnchorMaps`,
/// `for crate::x::AnchorMaps`), and inherent blocks under any
/// qualifier/generic spelling. Exotic headers that defeat the
/// strict parse fall back to a conservative substring heuristic —
/// never to silence. Non-ASCII bytes fail loudly: the scanners are
/// ASCII-shape based, and `rustc` accepts non-ASCII inter-token
/// gaps (U+200E, U+0085) the ASCII tests cannot see.
fn scan_anchor_impls(code: &str) -> Result<(usize, bool), String> {
    require_ascii_audit_input(code, "impl scan input")?;
    let mut inherent = 0;
    let mut trait_impl = false;
    for (_, is_trait) in anchor_impls(code) {
        if is_trait {
            trait_impl = true;
        } else {
            inherent += 1;
        }
    }
    Ok((inherent, trait_impl))
}

/// Byte offset of the inherent `impl AnchorMaps` keyword in
/// noise-blanked production `code`, or `None`.
fn find_inherent_anchor_impl(code: &str) -> Option<usize> {
    anchor_impls(code)
        .into_iter()
        .find_map(|(at, is_trait)| (!is_trait).then_some(at))
}

/// Whether `name` is a Rust strict or reserved keyword (`if`,
/// `return`, ...): keywords can never name a macro, so `!` after one
/// is unary negation, never an invocation. A `r#`-quoted ident
/// still counts as an invocation (syntactically one); the caller
/// checks the `#`.
fn is_rust_keyword(name: &str) -> bool {
    matches!(
        name,
        "as" | "break"
            | "const"
            | "continue"
            | "crate"
            | "else"
            | "enum"
            | "extern"
            | "false"
            | "fn"
            | "for"
            | "if"
            | "impl"
            | "in"
            | "let"
            | "loop"
            | "match"
            | "mod"
            | "move"
            | "mut"
            | "pub"
            | "ref"
            | "return"
            | "self"
            | "Self"
            | "static"
            | "struct"
            | "super"
            | "trait"
            | "true"
            | "type"
            | "unsafe"
            | "use"
            | "where"
            | "while"
            | "async"
            | "await"
            | "dyn"
            | "gen"
            | "abstract"
            | "become"
            | "box"
            | "do"
            | "final"
            | "macro"
            | "override"
            | "priv"
            | "typeof"
            | "unsized"
            | "virtual"
            | "yield"
            | "try"
    )
}

/// Forbid macros in the handle region: no `macro_rules` in
/// production code at all, and no macro invocations inside the
/// `impl AnchorMaps` block except the two allowlisted
/// `std::ptr::addr_of_mut!` call sites (pinned by count). An
/// invocation is `!` preceded (across whitespace) by an identifier
/// char and followed (across whitespace) by `(`, `[`, or `{` — a
/// spaced `mac ! ()` compiles, and comments blank to spaces
/// upstream, so adjacency is not required. `!=` never matches, and
/// neither does unary `!` after a strict keyword (`if !(...)`,
/// `return !(...)`): keywords can never name a macro. Non-ASCII
/// bytes fail loudly (the gap/ident scans are ASCII-shape based).
/// An external `#[macro_use]` definition needs no in-file search:
/// whatever defines the macro, invoking it in the region fails
/// this scan. Returns the rejection reason instead of panicking so
/// proofs can assert rejection.
fn check_handle_region_has_no_macros(code: &str) -> Result<(), String> {
    require_ascii_audit_input(code, "macro forbid input")?;
    if code.contains("macro_rules") {
        return Err("production code must not define macro_rules".to_string());
    }
    let offset =
        find_inherent_anchor_impl(code).ok_or_else(|| "no inherent impl AnchorMaps".to_string())?;
    let end = offset + impl_block_end(&code[offset..]);
    let region = &code[offset..end];
    let bytes = region.as_bytes();
    let mut allowlisted = 0;
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'!' {
            let mut back = index;
            while back > 0 && bytes[back - 1].is_ascii_whitespace() {
                back -= 1;
            }
            let prev = back
                .checked_sub(1)
                .and_then(|at| bytes.get(at).copied())
                .unwrap_or(b' ');
            let mut fwd = index + 1;
            while fwd < bytes.len() && bytes[fwd].is_ascii_whitespace() {
                fwd += 1;
            }
            let next = bytes.get(fwd).copied().unwrap_or(b' ');
            let prev_ident = prev.is_ascii_alphanumeric() || prev == b'_';
            let next_delim = next == b'(' || next == b'[' || next == b'{';
            if prev_ident && next_delim {
                let mut start = back;
                while start > 0
                    && (bytes[start - 1].is_ascii_alphanumeric()
                        || bytes[start - 1] == b'_'
                        || bytes[start - 1] == b':')
                {
                    start -= 1;
                }
                let name = &region[start..back];
                // A strict keyword ahead of `!` is unary negation
                // (`if !(...)`), never an invocation -- unless the
                // ident is `r#`-quoted, which still reads as one.
                let raw = start > 0 && bytes[start - 1] == b'#';
                if !raw && is_rust_keyword(name) {
                    index += 1;
                    continue;
                }
                if name == "std::ptr::addr_of_mut" {
                    allowlisted += 1;
                } else {
                    return Err(format!("macro invocation in the handle region: {name}!"));
                }
            }
        }
        index += 1;
    }
    if allowlisted != 2 {
        return Err(format!(
            "expected exactly 2 allowlisted addr_of_mut! sites, found {allowlisted}"
        ));
    }
    Ok(())
}

/// Enumerate the methods of an `impl AnchorMaps` block (the text
/// after `impl AnchorMaps`): (public, private, `#[cfg(test)]`-gated)
/// name sets. The block range comes from brace matching (immune to a
/// body brace dedented to column 0, which would truncate a
/// first-`}` scan and hide later methods); method lines parse with
/// [`parse_impl_method`], any visibility/modifier spelling. Shared by
/// the exact-API test and the bypass-mutation proofs below.
/// Byte offset just past the `impl` block's closing brace in
/// `block` (the text from the `impl` keyword): brace matching from
/// the first `{`, immune to a body brace dedented to column 0.
fn impl_block_end(block: &str) -> usize {
    let mut depth = 0i32;
    let mut started = false;
    let mut offset = 0;
    for line in block.split_inclusive('\n') {
        for ch in strip_line_noise(line).chars() {
            match ch {
                '{' => {
                    depth += 1;
                    started = true;
                }
                '}' => depth -= 1,
                _ => {}
            }
        }
        offset += line.len();
        if started && depth == 0 {
            return offset;
        }
    }
    panic!("impl block end");
}

/// Whether a stripped, still-unparsed candidate could be an
/// incomplete method signature whose remainder follows on the next
/// line: optional complete attributes, `pub` (plus an optionally
/// still-open `(...)` group), qualifier words, then `fn` plus at
/// most a bare name (or a still-open `<...>` group). Anything else
/// never continues: bodies (`unsafe {`), associated items
/// (`const X: ...`, `type ...`), bare `#` lines (split attributes
/// stay out of scope), and complete trailing tokens.
fn signature_prefix_open(candidate: &str) -> bool {
    let mut text = candidate.trim_start();
    // Leading complete `# [...]` spans (string-aware, as in the
    // method parser); a trailing bare `#` never continues.
    loop {
        let probe = text.trim_start();
        let Some(bracketed) = probe
            .strip_prefix('#')
            .map(str::trim_start)
            .filter(|tail| tail.starts_with('['))
        else {
            text = probe;
            break;
        };
        let mut depth = 0i32;
        let mut end = None;
        let mut in_string = false;
        let mut escaped = false;
        for (offset, byte) in bracketed.bytes().enumerate() {
            if in_string {
                if escaped {
                    escaped = false;
                } else if byte == b'\\' {
                    escaped = true;
                } else if byte == b'"' {
                    in_string = false;
                }
                continue;
            }
            match byte {
                b'"' => in_string = true,
                b'[' => depth += 1,
                b']' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(offset);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(close) = end else {
            return false;
        };
        text = bracketed[close + 1..].trim_start();
    }
    // An attribute-only line gates from above (the `previous`
    // path), it never continues a signature.
    if text.is_empty() || text.starts_with('#') {
        return false;
    }
    if let Some(tail) = strip_rust_word(text, "pub") {
        text = tail.trim_start();
        if text.starts_with('(') {
            let mut depth = 0i32;
            let mut closed = None;
            for (offset, ch) in text.char_indices() {
                match ch {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            closed = Some(offset);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            // A still-open visibility group continues on the next
            // line.
            let Some(close) = closed else {
                return true;
            };
            text = text[close + 1..].trim_start();
        }
    }
    // Qualifier words (order-insensitive here: complete lines
    // parse before this check ever runs).
    loop {
        let mut advanced = false;
        for word in ["const", "unsafe", "async"] {
            if let Some(tail) = strip_rust_word(text, word) {
                text = tail.trim_start();
                advanced = true;
                break;
            }
        }
        if !advanced {
            break;
        }
    }
    if text.is_empty() {
        // Bare qualifiers (`pub`, `pub const`) continue.
        return true;
    }
    let Some(tail) = strip_rust_word(text, "fn") else {
        return false;
    };
    let tail = tail.trim_start();
    let name: String = tail
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    if name.is_empty() || name.chars().next().is_some_and(|c| c.is_numeric()) {
        // `fn` alone continues; anything else non-name closes.
        return tail.is_empty();
    }
    let after = tail[name.len()..].trim_start();
    if after.is_empty() {
        return true;
    }
    // A still-open generic group continues; anything else closes.
    if after.starts_with('<') {
        let mut depth = 0i32;
        for ch in after.chars() {
            match ch {
                '<' => depth += 1,
                '>' => depth -= 1,
                _ => {}
            }
        }
        return depth > 0;
    }
    false
}

/// Enumerated `impl AnchorMaps` API: (public, private,
/// `#[cfg(test)]`-gated) name sets.
type AnchorApiSets = (BTreeSet<String>, BTreeSet<String>, BTreeSet<String>);

fn anchor_maps_api(block: &str) -> Result<AnchorApiSets, String> {
    require_ascii_audit_input(block, "API enumeration input")?;
    let end = impl_block_end(block);
    let mut public = BTreeSet::new();
    let mut private = BTreeSet::new();
    let mut gated = BTreeSet::new();
    let mut previous = String::new();
    // A signature broken across lines (`pub` / `(crate) fn ...`,
    // `pub fn name` / `(...)`) still enumerates: an unparsed
    // candidate that is a strict signature prefix continues on the
    // next line. A pending prefix that derails -- or dangles at the
    // block end -- fails loudly instead of vanishing.
    let mut pending = String::new();
    for line in block[..end].lines() {
        // Strip each physical line BEFORE joining: a trailing `//`
        // comment ends at its own newline, never swallowing the
        // continuation line (re-stripping inside the method parser
        // is idempotent on valid code).
        let clean = strip_line_noise(line);
        let candidate = if pending.is_empty() {
            clean
        } else {
            format!("{pending}\n{clean}")
        };
        // The gate attribute sits immediately above its method — or
        // on the same line ahead of it. Whitespace-insensitive: a
        // spaced `# [cfg(test)]` line gates exactly like the tight
        // spelling.
        let prev_flat: String = previous.chars().filter(|c| !c.is_whitespace()).collect();
        let prev_gated = prev_flat == "#[cfg(test)]";
        if let Some((name, is_public, same_line_gate)) = parse_impl_method(&candidate) {
            if prev_gated || same_line_gate {
                gated.insert(name.clone());
            }
            if is_public {
                public.insert(name);
            } else {
                private.insert(name);
            }
            previous = candidate;
            pending.clear();
        } else if signature_prefix_open(&candidate) {
            pending = candidate;
        } else if pending.is_empty() {
            previous = candidate;
        } else {
            return Err(format!(
                "unclassifiable method-like text in the AnchorMaps impl: {candidate:?}"
            ));
        }
    }
    if !pending.is_empty() {
        return Err(format!(
            "dangling signature prefix at the end of the AnchorMaps impl: {pending:?}"
        ));
    }
    Ok((public, private, gated))
}

/// The API enumeration sees through visibility and modifier bypasses:
/// a `pub(crate) fn` fd accessor and a `pub const fn` reader, added to
/// a copy of the real sources in memory, must both show up in the
/// public set (where the exact-set assertion would then fail).
#[test]
fn anchor_api_enumeration_catches_bypass_signatures() {
    let code = crate::test_support::split_sources::production("src/attach/identity_iter.rs");
    let api_of = |code: &str| {
        // Re-blank inside: bypass mutations land after any outer
        // blanking, so the enumeration must see through them here.
        let blanked = blank_rust_noise(code);
        let offset = find_inherent_anchor_impl(&blanked).expect("impl block");
        anchor_maps_api(&blanked[offset..])
    };
    for smuggled in [
        "    pub(crate) fn raw_hash_fd(&self) -> i32 { 0 }\n",
        "    pub const fn fd_accessor(&self) -> i32 { 0 }\n",
    ] {
        let mutated = code.replacen("    pub fn new(", &format!("{smuggled}    pub fn new("), 1);
        assert_ne!(mutated, code, "mutation must apply");
        let (public, _, _) = api_of(&mutated).expect("bypass api scans");
        let name = smuggled
            .split("fn ")
            .nth(1)
            .expect("fn name")
            .split('(')
            .next()
            .expect("name end");
        assert!(
            public.contains(name),
            "enumeration must catch the bypass signature {name}"
        );
    }
    // Block-comment-hidden method (astra N2a): a `/* } */` line ends
    // a naive brace scan early, hiding the live method after it.
    let hidden = code.replacen(
            "        Self::update(self.slots.as_fd(), &slot.to_ne_bytes(), &addr.to_ne_bytes())\n    }\n}",
            "        Self::update(self.slots.as_fd(), &slot.to_ne_bytes(), &addr.to_ne_bytes())\n    }\n    /* } */\n    pub fn smuggled_block(&self) -> i32 { 0 }\n}",
            1,
        );
    assert_ne!(hidden, code, "comment-hiding mutation must apply");
    let (public, _, _) = api_of(&hidden).expect("hidden api scans");
    assert!(
        public.contains("smuggled_block"),
        "enumeration must see through block comments"
    );
    // Same-line-attributed method (astra N3): the line starts with
    // `#`, not a qualifier.
    let attributed = code.replacen(
        "    pub fn new(",
        "    #[inline] pub fn smuggled_attr(&self) -> i32 { 0 }\n    pub fn new(",
        1,
    );
    assert_ne!(attributed, code, "attribute mutation must apply");
    let (public, _, _) = api_of(&attributed).expect("attributed api scans");
    assert!(
        public.contains("smuggled_attr"),
        "enumeration must parse fn after same-line attributes"
    );
    // Spaced attributes and visibility (fix round 4, item 05):
    // `# [inline]`, `# /*gap*/ [inline]`, and `pub (crate) fn`
    // all compile — each smuggled accessor must still enumerate.
    for (smuggled, name) in [
        (
            "    # [inline] pub fn smuggled_spaced_attr(&self) -> i32 { 0 }\n",
            "smuggled_spaced_attr",
        ),
        (
            "    # /*gap*/ [inline] pub fn smuggled_gap_attr(&self) -> i32 { 0 }\n",
            "smuggled_gap_attr",
        ),
        (
            "    pub (crate) fn smuggled_spaced_vis(&self) -> i32 { 0 }\n",
            "smuggled_spaced_vis",
        ),
    ] {
        let mutated = code.replacen("    pub fn new(", &format!("{smuggled}    pub fn new("), 1);
        assert_ne!(mutated, code, "spacing mutation {name} must apply");
        let (public, _, _) = api_of(&mutated).expect("spaced api scans");
        assert!(
            public.contains(name),
            "enumeration must catch the spaced spelling {name}"
        );
    }
    // Non-ASCII inter-token gaps (fix round 5): `rustc` accepts
    // U+200E and U+0085 where the ASCII spacing checks look
    // (`pub`/`(crate)`, `#`/`[`), so each smuggled spelling must
    // fail the audit loudly instead of vanishing. Fixtures are
    // byte-built (`char::from_u32`, never literal non-ASCII) and
    // byte-asserted.
    let lrm = char::from_u32(0x200E).expect("U+200E exists");
    let nel = char::from_u32(0x0085).expect("U+0085 exists");
    let unicode: [(String, &[u8]); 4] = [
        (
            format!("    pub{lrm}(crate) fn smuggled_unicode_vis(&self) -> i32 {{ 0 }}\n"),
            &[0xE2, 0x80, 0x8E],
        ),
        (
            format!("    #{lrm}[inline] pub fn smuggled_unicode_attr(&self) -> i32 {{ 0 }}\n"),
            &[0xE2, 0x80, 0x8E],
        ),
        (
            format!("    pub{nel}(crate) fn smuggled_unicode_nel(&self) -> i32 {{ 0 }}\n"),
            &[0xC2, 0x85],
        ),
        (
            format!("    #{nel}[inline] pub fn smuggled_unicode_attr_nel(&self) -> i32 {{ 0 }}\n"),
            &[0xC2, 0x85],
        ),
    ];
    for (smuggled, utf8) in unicode {
        assert!(
            smuggled.as_bytes().windows(utf8.len()).any(|w| w == utf8),
            "fixture must carry the {utf8:02X?} bytes"
        );
        let mutated = code.replacen("    pub fn new(", &format!("{smuggled}    pub fn new("), 1);
        assert_ne!(mutated, code, "unicode mutation must apply");
        assert!(
            api_of(&mutated).is_err(),
            "enumeration must fail loudly on non-ASCII gaps: {smuggled:?}"
        );
    }
    // Newline-split signatures (fix round 5): `rustc` accepts a
    // method signature broken across lines, so each smuggled
    // spelling must still enumerate.
    for (smuggled, name) in [
        (
            "    pub\n    (crate) fn smuggled_split_vis(&self) -> i32 { 0 }\n",
            "smuggled_split_vis",
        ),
        (
            "    pub fn smuggled_split_params\n    (&self) -> i32 { 0 }\n",
            "smuggled_split_params",
        ),
    ] {
        let mutated = code.replacen("    pub fn new(", &format!("{smuggled}    pub fn new("), 1);
        assert_ne!(mutated, code, "split mutation {name} must apply");
        let (public, _, _) = api_of(&mutated).expect("split api scans");
        assert!(
            public.contains(name),
            "enumeration must catch the split spelling {name}"
        );
    }
}

/// The impl-block predicates see through comments and paths: a
/// trait impl for `self::AnchorMaps` (sol F1/S5), a commented
/// `for` (astra N2b), and a commented inherent header (a second
/// inherent block must count) — each proven by appending the
/// bypass to a copy of the real production code in memory.
#[test]
fn anchor_impl_predicates_catch_comment_and_path_bypasses() {
    let production = crate::test_support::split_sources::production("src/attach/identity_iter.rs");
    let code = blank_rust_noise(production);
    assert_eq!(
        scan_anchor_impls(&code).expect("real code scans"),
        (1, false),
        "real code: exactly one inherent block, no trait impl"
    );
    let slf = format!("{code}\nimpl std::fmt::Debug for self::AnchorMaps {{}}\n");
    assert!(
        scan_anchor_impls(&blank_rust_noise(&slf))
            .expect("path bypass scans")
            .1,
        "`for self::AnchorMaps` must read as a trait impl"
    );
    let commented = format!("{code}\nimpl Foo for /*x*/ AnchorMaps {{}}\n");
    assert!(
        scan_anchor_impls(&blank_rust_noise(&commented))
            .expect("commented bypass scans")
            .1,
        "commented `for` impl must read as a trait impl"
    );
    let second = format!("{code}\nimpl /*x*/ AnchorMaps {{}}\n");
    assert_eq!(
        scan_anchor_impls(&blank_rust_noise(&second))
            .expect("second inherent scans")
            .0,
        2,
        "commented inherent impl must count"
    );
    // Generic trait arguments on the trait path (fix round 4, item
    // 04): the trait name parses, then a balanced `<…>` span, then
    // `for AnchorMaps` — each must read as a trait impl, never
    // silence (the `AsRef<OwnedFd>` spelling is a working fd leak
    // via `as_ref`).
    for header in [
        "impl<T> Evil<T> for AnchorMaps {}",
        "impl Evil2<T> for AnchorMaps {}",
        "impl AsRef<OwnedFd> for AnchorMaps {}",
    ] {
        let mutated = format!("{code}\n{header}\n");
        assert!(
            scan_anchor_impls(&blank_rust_noise(&mutated))
                .expect("generic header scans")
                .1,
            "`{header}` must read as a trait impl"
        );
    }
    // Spaced qualified subject paths (fix round 5): gaps around
    // `::` compile (`for self :: AnchorMaps`, comment-separated --
    // blanked to spaces upstream -- and leading `:: AnchorMaps`),
    // so each must read as a trait impl, never silence.
    for header in [
        "impl Evil for self :: AnchorMaps {}",
        "impl AsRef<OwnedFd> for self /*gap*/ :: AnchorMaps {}",
        "impl Evil for :: AnchorMaps {}",
        "impl Evil for crate :: AnchorMaps {}",
    ] {
        let mutated = format!("{code}\n{header}\n");
        assert!(
            scan_anchor_impls(&blank_rust_noise(&mutated))
                .expect("spaced header scans")
                .1,
            "`{header}` must read as a trait impl"
        );
    }
    // Raw-identifier subjects (fix round 5): `r#AnchorMaps` denotes
    // the same type, so a trait impl for it must read as a trait
    // impl -- and a bare `impl r#AnchorMaps` as a second inherent
    // block, never silence.
    for header in [
        "impl AsRef<OwnedFd> for r#AnchorMaps {}",
        "impl std::fmt::Debug for r#AnchorMaps {}",
    ] {
        let mutated = format!("{code}\n{header}\n");
        assert!(
            scan_anchor_impls(&blank_rust_noise(&mutated))
                .expect("raw-ident header scans")
                .1,
            "`{header}` must read as a trait impl"
        );
    }
    let inherent = format!("{code}\nimpl r#AnchorMaps {{}}\n");
    assert_eq!(
        scan_anchor_impls(&blank_rust_noise(&inherent)).expect("inherent raw scans"),
        (2, false),
        "`impl r#AnchorMaps` must read as a second inherent block"
    );
    // Generic-nested names (fix round 5): `impl Wrapper<AnchorMaps>`
    // is an unrelated inherent block -- `AnchorMaps` occurs only
    // inside `<...>` -- so the scan must stay `(1, false)`.
    let wrapped = format!("{code}\nimpl Wrapper<AnchorMaps> {{}}\n");
    assert_eq!(
        scan_anchor_impls(&blank_rust_noise(&wrapped)).expect("wrapped header scans"),
        (1, false),
        "`impl Wrapper<AnchorMaps>` must not count as an AnchorMaps block"
    );
    // Non-ASCII in an impl header (fix round 5): a U+200E or
    // U+0085 gap between `for` and the subject must fail the
    // scan loudly. Byte-built (`char::from_u32`, never literal
    // non-ASCII) and byte-asserted.
    let lrm = char::from_u32(0x200E).expect("U+200E exists");
    let nel = char::from_u32(0x0085).expect("U+0085 exists");
    let non_ascii: [(String, &[u8]); 2] = [
        (
            format!("impl Evil for{lrm}AnchorMaps {{}}"),
            &[0xE2, 0x80, 0x8E],
        ),
        (format!("impl Evil for{nel}AnchorMaps {{}}"), &[0xC2, 0x85]),
    ];
    for (header, utf8) in non_ascii {
        assert!(
            header.as_bytes().windows(utf8.len()).any(|w| w == utf8),
            "fixture must carry the {utf8:02X?} bytes"
        );
        let mutated = format!("{code}\n{header}\n");
        assert!(
            scan_anchor_impls(&blank_rust_noise(&mutated)).is_err(),
            "scan must fail loudly on non-ASCII: {header:?}"
        );
    }
}
