
/// The kernel never receives an inode address in a record struct
/// through an audited flow: the record fields are exactly the ABI
/// names, `seq_write` passes `&record`, and no `emit(...)` argument
/// smuggles an inode-derived value into an existing record field —
/// directly, renamed through an assignment (`start = addr`) the
/// argument text hides, laundered through a compound assignment,
/// laid out across a line break, computed with binary `&`, or
/// stored through a dereference. Producer mutations (an inode
/// address into `start`, into the DUP alias field, through a
/// pre-emit assignment, through an intermediate, through each
/// compound operator, same-line, split-line, binary-`&`, and
/// through-deref) must fail the audit — proven by mutating the
/// real sources in memory. Outside the envelope by design, and
/// backstopped by the object digest pin instead (any such source
/// change trips `identity_object_digest_pinned`): inter-procedural
/// flows (wrapper functions), `p->f`/`p.f`/`a[i]` and
/// pointer-declaration aliasing, `memcpy`-style block copies, and
/// `&(`-forms.
#[test]
fn kernel_records_carry_no_inode_addresses_in_audited_flows() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    for path in [
        "crates/ebpf/native/vma_identity.h",
        "crates/ebpf/native/vma_identity.c",
    ] {
        let source = std::fs::read_to_string(root.join(path)).expect("read C source");
        audit_identity_c_source(&source, path).expect("real sources pass the audit");
    }
    // The record struct's fields are exactly the ABI names.
    let header =
        std::fs::read_to_string(root.join("crates/ebpf/native/vma_identity.h")).expect("header");
    let record = header
        .split_once("struct p11_vma_identity_record {")
        .expect("record struct")
        .1
        .split_once("};")
        .expect("record end")
        .0;
    assert!(
        !record.contains("inode"),
        "record struct must not mention inodes"
    );
    // Producer mutation 1: the inode address into `start`.
    let path = "crates/ebpf/native/vma_identity.c";
    let c = std::fs::read_to_string(root.join(path)).expect("read C source");
    let mutated = c.replacen(
        "emit(ctx, P11_IDENT_KIND_VMA, tgid_u, start, end, verdict,",
        "emit(ctx, P11_IDENT_KIND_VMA, tgid_u, addr, end, verdict,",
        1,
    );
    assert_ne!(mutated, c, "mutation 1 must apply");
    assert!(
        audit_identity_c_source(&mutated, path).is_err(),
        "mutation 1 (addr into start) must fail the audit"
    );
    // Producer mutation 2: the inode address into the DUP alias field.
    let mutated = c.replacen(
        "emit(ctx, P11_IDENT_KIND_ANCHOR, slot, found->slot, 0,",
        "emit(ctx, P11_IDENT_KIND_ANCHOR, slot, addr, 0,",
        1,
    );
    assert_ne!(mutated, c, "mutation 2 must apply");
    assert!(
        audit_identity_c_source(&mutated, path).is_err(),
        "mutation 2 (addr into DUP field) must fail the audit"
    );
    // Producer mutation 3: rename the leak through an assignment —
    // `start = addr` immediately before the existing target emit.
    // The argument text stays clean (`start`), so a lexical audit
    // survives this; the data-flow audit must fail it.
    let mutated = c.replacen(
        "    emit(ctx, P11_IDENT_KIND_VMA, tgid_u, start, end, verdict,",
        "    start = addr;\n    emit(ctx, P11_IDENT_KIND_VMA, tgid_u, start, end, verdict,",
        1,
    );
    assert_ne!(mutated, c, "mutation 3 must apply");
    assert!(
        audit_identity_c_source(&mutated, path).is_err(),
        "mutation 3 (start = addr before emit) must fail the audit"
    );
    // Producer mutation 4: the same leak through an intermediate —
    // taint must propagate across assignments.
    let mutated = c.replacen(
            "    emit(ctx, P11_IDENT_KIND_VMA, tgid_u, start, end, verdict,",
            "    u64 smuggled = addr;\n    start = smuggled;\n    emit(ctx, P11_IDENT_KIND_VMA, tgid_u, start, end, verdict,",
            1,
        );
    assert_ne!(mutated, c, "mutation 4 must apply");
    assert!(
        audit_identity_c_source(&mutated, path).is_err(),
        "mutation 4 (addr through an intermediate) must fail the audit"
    );
    // Producer mutation 5: launder taint through a compound
    // assignment — `+=` reads the tainted old value, so a clean rhs
    // must NOT clear it.
    for op in ["+=", "-=", "|=", "&=", "<<="] {
        let mutated = c.replacen(
                "    emit(ctx, P11_IDENT_KIND_VMA, tgid_u, start, end, verdict,",
                &format!(
                    "    start = addr;\n    start {op} 0;\n    emit(ctx, P11_IDENT_KIND_VMA, tgid_u, start, end, verdict,"
                ),
                1,
            );
        assert_ne!(mutated, c, "mutation 5 ({op}) must apply");
        assert!(
            audit_identity_c_source(&mutated, path).is_err(),
            "mutation 5 (launder through `{op}`) must fail the audit"
        );
    }
    // Producer mutation 6: same-line `start = addr; emit(...)` — the
    // emit check must see the assignment before it on its own line.
    let mutated = c.replacen(
        "    emit(ctx, P11_IDENT_KIND_VMA, tgid_u, start, end, verdict,",
        "    start = addr; emit(ctx, P11_IDENT_KIND_VMA, tgid_u, start, end, verdict,",
        1,
    );
    assert_ne!(mutated, c, "mutation 6 must apply");
    assert!(
        audit_identity_c_source(&mutated, path).is_err(),
        "mutation 6 (same-line start = addr; emit) must fail the audit"
    );
    // Producer mutation 7: split-line assignment — both the
    // before-`=` split (`start` / `= addr;`) and the brief-exact
    // after-`=` split (`start =` / `addr;`) must taint across the
    // line break, not clear on an empty-looking rhs.
    for stmt in ["    start\n    = addr;", "    start =\n    addr;"] {
        let mutated = c.replacen(
            "    emit(ctx, P11_IDENT_KIND_VMA, tgid_u, start, end, verdict,",
            &format!("{stmt}\n    emit(ctx, P11_IDENT_KIND_VMA, tgid_u, start, end, verdict,"),
            1,
        );
        assert_ne!(mutated, c, "mutation 7 ({stmt:?}) must apply");
        assert!(
            audit_identity_c_source(&mutated, path).is_err(),
            "mutation 7 (split-line assignment {stmt:?}) must fail the audit"
        );
    }
    // Producer mutation 8: binary `&` is not address-of —
    // `start = ~0ULL & addr` must taint, spaced or spaceless, and so
    // must `&` after a postfix operand (`mask-- & addr`, `p++ &
    // addr`) or a char-literal operand (`-'x' & addr`).
    for rhs in [
        "~0ULL & addr",
        "~0ULL&addr",
        "mask-- & addr",
        "p++ & addr",
        "-'x' & addr",
    ] {
        let mutated = c.replacen(
            "    emit(ctx, P11_IDENT_KIND_VMA, tgid_u, start, end, verdict,",
            &format!(
                "    start = {rhs};\n    emit(ctx, P11_IDENT_KIND_VMA, tgid_u, start, end, verdict,"
            ),
            1,
        );
        assert_ne!(mutated, c, "mutation 8 ({rhs}) must apply");
        assert!(
            audit_identity_c_source(&mutated, path).is_err(),
            "mutation 8 (binary `&` in `{rhs}`) must fail the audit"
        );
    }
    // Producer mutation 9: a tainted through-deref store outside the
    // bookkeeping allowlist — `*pp = addr` must fail (the real
    // `*slot_cell = addr` line passes by exact-text allowlist, and a
    // reformatted twin fails loudly).
    for (from, to) in [
        ("    *slot_cell = addr;", "    *pp = addr;"),
        ("    *slot_cell = addr;", "    *slot_cell=addr;"),
    ] {
        let mutated = c.replacen(from, to, 1);
        assert_ne!(mutated, c, "mutation 9 ({to}) must apply");
        assert!(
            audit_identity_c_source(&mutated, path).is_err(),
            "mutation 9 (deref store `{to}`) must fail the audit"
        );
    }
    // Parenthesized assignment targets (fix round 4, item 08):
    // the record/deref checks run on the full lhs, so
    // paren-wrapped spellings fail exactly like the bare ones —
    // plus a plain `record.field` store, previously unproven.
    for stmt in [
        "(record.start) = addr;",
        "(*pp) = addr;",
        "*(&start) = addr;",
        "record.start = addr;",
    ] {
        assert!(
            audit_c_chunk(stmt, "chunk").is_err(),
            "record/deref store `{stmt}` must fail the audit"
        );
    }
    // `(start) = addr` must taint `start`, so a later emit of it
    // fails.
    assert!(
        audit_c_chunk(
            "    (start) = addr;\n    emit(ctx, 1, 2, start, 0, 0, 0);\n",
            "chunk"
        )
        .is_err(),
        "a parenthesized store must propagate taint to the emit"
    );
    // Control-flow-prefixed stores (fix round 5): an unbraced `if`
    // prefix must not hide a tainted store from the emit check, nor
    // a through-deref store from the deref check -- the balanced
    // condition is not the target.
    for stmt in [
        "    if (1)start = addr;\n    emit(ctx, 1, 2, start, 0, 0, 0);\n",
        "    if (*word_cell) start = addr;\n    emit(ctx, 1, 2, start, 0, 0, 0);\n",
    ] {
        assert!(
            audit_c_chunk(stmt, "chunk").is_err(),
            "control-flow-prefixed store must propagate taint: {stmt:?}"
        );
    }
    for stmt in ["    if (ok) *pp = addr;\n", "    if (1) *pp = addr;\n"] {
        assert!(
            audit_c_chunk(stmt, "chunk").is_err(),
            "control-flow-prefixed deref store must fail: {stmt:?}"
        );
    }
    // Call-in-deref targets (breaker micro-fix B1): in `*f() =
    // addr` the trailing `(` is a call suffix, not a
    // control-flow prefix, so the through-deref store must fail
    // loudly. Both spellings are clang-18-valid C.
    for stmt in ["    *getp() = addr;\n", "    *target() = addr;\n"] {
        assert!(
            audit_c_chunk(stmt, "chunk").is_err(),
            "call-in-deref store must fail the audit: {stmt:?}"
        );
    }
    // Conditional kills under unbraced `if` (breaker micro-fix
    // B3b): `if (0) start = 0` may never execute, so the kill
    // must not clear taint before the emit -- while a braced
    // kill still clears (pre-existing flow-insensitivity,
    // unchanged).
    assert!(
        audit_c_chunk(
            "    start = addr;\n    if (0) start = 0;\n    emit(ctx, 1, 2, start, 0, 0, 0);\n",
            "chunk"
        )
        .is_err(),
        "an unbraced-`if` kill must not clear taint"
    );
    audit_c_chunk(
        "    start = addr;\n    if (c) { start = 0; }\n    emit(ctx, 1, 2, start, 0, 0, 0);\n",
        "chunk",
    )
    .expect("a braced kill still clears taint");
    // No-regression control: a compound operator outside parens
    // (`(x) += ...`) still tracks taint on the unwrapped target.
    assert!(
        audit_c_chunk(
            "    start = addr;\n    (start) += 0;\n    emit(ctx, 1, 2, start, 0, 0, 0);\n",
            "chunk"
        )
        .is_err(),
        "`(x) += ...` must keep taint on the unwrapped target"
    );
    // Line-spliced postfix (fix round 5): C translation phase 2
    // joins `mask-\<newline>-` into `mask--` before anything else,
    // so the audit must see the operand too -- `& addr` stays binary
    // and taints.
    assert!(
        audit_c_chunk(
            "    start = mask-\\\n- & addr;\n    emit(ctx, 1, 2, start, 0, 0, 0);\n",
            "chunk"
        )
        .is_err(),
        "a line-spliced postfix operand must keep binary-`&` taint"
    );
    // A splice inside a line comment continues it (phase 2 precedes
    // comment stripping): the emit below is commented out, so the
    // chunk passes for a different reason than the live-emit case.
    audit_c_chunk(
        "    start = addr; // trailing \\\n    emit(ctx, 1, 2, start, 0, 0, 0);\n",
        "chunk",
    )
    .expect("a spliced line comment must swallow the emit");
    // Legitimate address-of uses stay untainted: `&addr` as a lookup
    // key never taints the result — while binary `&` does.
    audit_c_chunk(
        "    x = f(&addr);\n    emit(ctx, 1, 2, x, 0, 0, 0);\n",
        "chunk",
    )
    .expect("address-of must not taint");
    assert!(
        audit_c_chunk(
            "    x = y & addr;\n    emit(ctx, 1, 2, x, 0, 0, 0);\n",
            "chunk"
        )
        .is_err(),
        "binary `&` must taint"
    );
}

/// sol-F2 (W3-2 fix-forward): translation phase 2 is single-pass —
/// on `// gap \\<CR><LF><LF>start = addr;` the first backslash is
/// kept (followed by `\`, not a newline) and the second splices the
/// CRLF, so the LF ends the comment and the assignment stays live.
/// The two-pass cascade re-scanned the first pass's output and
/// spliced the created `\`+LF adjacency, commenting out a live
/// tainted emit (silence). `clang -E` retains the live statement.
#[test]
fn c_phase_2_unfolds_single_pass() {
    assert_eq!(unsplice_phase2(b"a\\\n b"), b"a b", "backslash-LF splices");
    assert_eq!(
        unsplice_phase2(b"a\\\r\nb"),
        b"ab",
        "backslash-CRLF splices"
    );
    assert_eq!(
        unsplice_phase2(b"a\\\\\n b"),
        b"a\\ b",
        "the first of two backslashes is kept"
    );
    assert_eq!(
        unsplice_phase2(b"a\\\\\r\n\nb"),
        b"a\\\nb",
        "the F2 shape: no rescan of emitted chars"
    );
    assert!(
        audit_c_chunk(
            "// gap \\\\\r\n\nstart = addr;\nemit(ctx, 1, 2, start, 0, 0, 0);\n",
            "chunk"
        )
        .is_err(),
        "the spliced comment must end at the LF: the tainted emit stays live"
    );
    // Control: a lone backslash-newline still continues the comment.
    audit_c_chunk("// gap \\\nemit(ctx, 1, 2, start, 0, 0, 0);\n", "chunk")
        .expect("a plain spliced comment still swallows the emit");
}

/// L1 (W3-2 evaluated, NOT gated): the prefix cut already behaves
/// as specified on every valid-C spelling — a call/comma prefix
/// always executes, so its store still kills taint (the `,` cut
/// predates the paren loop), while `if`/`while`/`for`/`switch`
/// cuts suppress the kill, and declaration specifiers after a
/// keyword cut still normalize to their name. Gating the paren
/// loop on literal keywords was rejected: on valid C the gate is
/// a no-op (a non-keyword `word(` with a trailing bare target is
/// not valid C outside macros), and on macro-wrapped control flow
/// (`IF(c) y = 0`) it would restore the kill — silence on a store
/// that may not execute. The over-approximation is load-bearing.
/// This test pins the evaluated behavior against regressions.
#[test]
fn c_prefix_cut_keyword_and_comma_behavior() {
    // A call-comma prefix always executes: the kill applies, so the
    // chunk passes.
    audit_c_chunk(
        "    start = addr;\n    f(x), start = 0;\n    emit(ctx, 1, 2, start, 0, 0, 0);\n",
        "chunk",
    )
    .expect("a call-comma prefix always executes: the kill applies");
    // Keyword cuts still suppress the kill (the store may not run).
    for keyword in ["if (c)", "while (c)", "for (;;)", "switch (c)"] {
        let chunk = format!(
            "    start = addr;\n    {keyword} start = 0;\n    emit(ctx, 1, 2, start, 0, 0, 0);\n"
        );
        assert!(
            audit_c_chunk(&chunk, "chunk").is_err(),
            "{keyword} must keep taint (the store may not execute)"
        );
    }
    // Declaration specifiers after a keyword cut still normalize:
    // the kill targets `start`, and stays suppressed.
    assert!(
            audit_c_chunk(
                "    start = addr;\n    if (c) unsigned start = 0;\n    emit(ctx, 1, 2, start, 0, 0, 0);\n",
                "chunk"
            )
            .is_err(),
            "a declaration after `if` still normalizes to its name"
        );
    // Macro-wrapped control flow stays loud: a keyword gate would
    // restore the kill here — silence on a conditional store.
    assert!(
        audit_c_chunk(
            "    start = addr;\n    IF(c) start = 0;\n    emit(ctx, 1, 2, start, 0, 0, 0);\n",
            "chunk"
        )
        .is_err(),
        "a macro-wrapped conditional store must keep taint"
    );
}

/// Blank Rust noise length-preservingly (every byte becomes a space
/// or stays, newlines kept): block comments `/*…*/` (nesting, as Rust
/// allows), line comments `//…`, and string/char literal contents
/// (normal, raw `r#*"…"*#`, and byte forms). The lexer is aware of
/// each form so markers inside one never open another (`/*` in a
/// string, `//` in a block comment, `"` in a comment); `'` opens a
/// char literal only for `'x'`/`'\…'` shapes, never for lifetimes
/// (`'a`, `'static`). What remains is code shape at identical byte
/// offsets. An unterminated block comment blanks through EOF — the
/// audited code compiles, so that only bites player-made mutations,
/// which then fail loudly (hidden methods break the exact sets).
fn blank_rust_noise(code: &str) -> String {
    let bytes = code.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    // Copy the byte verbatim (code shape); blank it (noise).
    while index < bytes.len() {
        let byte = bytes[index];
        let next = bytes.get(index + 1).copied().unwrap_or(0);
        // Line comment: pass through to (and including) the newline
        // — its contents are never code, but it ends there.
        if byte == b'/' && next == b'/' {
            out.push(b' ');
            out.push(b' ');
            index += 2;
            while index < bytes.len() && bytes[index] != b'\n' {
                out.push(b' ');
                index += 1;
            }
            continue;
        }
        // Block comment, nesting.
        if byte == b'/' && next == b'*' {
            let mut depth = 0i32;
            while index < bytes.len() {
                let pair = (bytes[index], bytes.get(index + 1).copied().unwrap_or(0));
                if pair == (b'/', b'*') {
                    depth += 1;
                    out.push(b' ');
                    out.push(b' ');
                    index += 2;
                } else if pair == (b'*', b'/') {
                    depth -= 1;
                    out.push(b' ');
                    out.push(b' ');
                    index += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    out.push(if bytes[index] == b'\n' { b'\n' } else { b' ' });
                    index += 1;
                }
            }
            continue;
        }
        // Raw string `r"…"`, `r#"…"#`, … (optionally `br`-prefixed):
        // copy the opener, blank the contents, copy the closer.
        let raw_opener = |at: usize| -> Option<(usize, usize)> {
            let mut hashes = 0;
            let mut cursor = at;
            if bytes.get(cursor) == Some(&b'b') {
                cursor += 1;
            }
            if bytes.get(cursor) != Some(&b'r') {
                return None;
            }
            cursor += 1;
            while bytes.get(cursor) == Some(&b'#') {
                hashes += 1;
                cursor += 1;
            }
            if bytes.get(cursor) != Some(&b'"') {
                return None;
            }
            Some((cursor + 1, hashes))
        };
        if let Some((contents, hashes)) = raw_opener(index) {
            for byte in &bytes[index..contents] {
                out.push(*byte);
            }
            index = contents;
            // Blank to the closing quote plus the same hashes.
            loop {
                if index < bytes.len() && bytes[index] == b'"' {
                    let mut cursor = index + 1;
                    let mut seen = 0;
                    while seen < hashes && bytes.get(cursor) == Some(&b'#') {
                        seen += 1;
                        cursor += 1;
                    }
                    if seen == hashes {
                        out.push(b'"');
                        out.extend(std::iter::repeat_n(b'#', hashes));
                        index = cursor;
                        break;
                    }
                }
                if index >= bytes.len() {
                    break;
                }
                out.push(if bytes[index] == b'\n' { b'\n' } else { b' ' });
                index += 1;
            }
            continue;
        }
        // Normal or byte string: copy the quotes/prefix, blank the
        // contents (`\"` and `\\` escapes respected).
        if byte == b'"' || (byte == b'b' && next == b'"') {
            if byte == b'b' {
                out.push(b'b');
                index += 1;
            }
            out.push(b'"');
            index += 1;
            while index < bytes.len() && bytes[index] != b'"' {
                if bytes[index] == b'\\' {
                    out.push(b' ');
                    index += 1;
                    if index < bytes.len() {
                        out.push(if bytes[index] == b'\n' { b'\n' } else { b' ' });
                        index += 1;
                    }
                    continue;
                }
                // A newline ends a normal (non-raw) string in valid
                // code; blank it as newline regardless.
                out.push(if bytes[index] == b'\n' { b'\n' } else { b' ' });
                index += 1;
            }
            if index < bytes.len() {
                out.push(b'"');
                index += 1;
            }
            continue;
        }
        // Char literal vs lifetime: `'x'` / `'\…'` copy through (with
        // blanked contents); `'a` / `'static` are lifetimes — the
        // quote is code shape, pass it through untouched.
        if byte == b'\'' {
            let is_char =
                (next == b'\\') || bytes.get(index + 2).is_some_and(|third| *third == b'\'');
            if is_char {
                out.push(b'\'');
                index += 1;
                while index < bytes.len() && bytes[index] != b'\'' {
                    if bytes[index] == b'\\' {
                        out.push(b' ');
                        index += 1;
                        if index < bytes.len() {
                            out.push(b' ');
                            index += 1;
                        }
                        continue;
                    }
                    out.push(b' ');
                    index += 1;
                }
                if index < bytes.len() {
                    out.push(b'\'');
                    index += 1;
                }
            } else {
                out.push(byte);
                index += 1;
            }
            continue;
        }
        out.push(byte);
        index += 1;
    }
    String::from_utf8(out).expect("blanking keeps UTF-8 boundaries")
}

/// The Rust noise blanker is lexically sound: nested block
/// comments blank fully, markers inside strings/chars/comments never
/// open a comment, lifetimes never open a char literal, and every
/// output is byte-identical in length (offsets survive).
#[test]
fn rust_noise_blanker_is_lexically_sound() {
    for (input, expected) in [
        ("a /* x /* y */ z */ b", "a                   b"),
        ("let s = \"/* no */\";", "let s = \"        \";"),
        ("// /* \ncode();", "      \ncode();"),
        ("fn f(x: &'a str) {}", "fn f(x: &'a str) {}"),
        ("let c = '{';", "let c = ' ';"),
        ("r#\"a\"b\"#;", "r#\"   \"#;"),
        ("b\"byte\";", "b\"    \";"),
    ] {
        let blanked = blank_rust_noise(input);
        assert_eq!(blanked, expected, "blanker input {input:?}");
        assert_eq!(blanked.len(), input.len(), "length preserved");
    }
    // A brace hidden in a block comment cannot truncate matching;
    // one in code still counts.
    assert_eq!(blank_rust_noise("/* } */ {}").matches('{').count(), 1);
}

/// Strip `//` comments and `"..."` string literals (with `\"`
/// escapes) from one line: what remains is code shape (braces, item
/// keywords). Single-quote char literals are passed through — the
/// audited block holds none with braces.
fn strip_line_noise(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    let mut in_string = false;
    while let Some(ch) = chars.next() {
        if in_string {
            if ch == '\\' {
                chars.next();
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        if ch == '"' {
            in_string = true;
            continue;
        }
        if ch == '/' && chars.peek() == Some(&'/') {
            break;
        }
        out.push(ch);
    }
    out
}

/// Parse one `impl AnchorMaps` method (logical) line: `Some((name,
/// public, same_line_gate))` for any visibility/modifier spelling
/// (`fn`, `pub fn`, `pub(crate) fn`, `pub (crate) fn`, `pub const
/// fn`, `const unsafe fn`, ...), `None` otherwise. The caller joins
/// newline-split signatures before calling, so a logical line may
/// span physical lines. Leading same-line attributes
/// (`#[inline] pub fn …`, including spaced `# [inline]` — comments
/// blank to spaces upstream) are scanned past to the item start,
/// and a same-line `#[cfg(test)]` gate is reported. Only lines that
/// START an item match — a method body cannot start with these
/// qualifiers, so `let f: fn(u32)` inside a body never matches —
/// and `fn` must be followed by a name plus `(` or `<`.
fn parse_impl_method(line: &str) -> Option<(String, bool, bool)> {
    let code = strip_line_noise(line);
    let mut rest = code.trim_start();
    let mut same_line_gate = false;
    loop {
        let probe = rest.trim_start();
        // An attribute opener: `#`, optional whitespace (a spaced
        // `# [attr]` compiles; comments blank to spaces upstream),
        // then `[`. Anything else starts the item.
        let bracketed = probe
            .strip_prefix('#')
            .map(|tail| tail.trim_start())
            .filter(|tail| tail.starts_with('['));
        let Some(bracketed) = bracketed else {
            rest = probe;
            break;
        };
        // Strip one balanced `[…]` span (string-aware, for
        // `#[doc = "…[…]…"]`).
        let bytes = bracketed.as_bytes();
        let mut depth = 0i32;
        let mut end = None;
        let mut in_string = false;
        let mut escaped = false;
        for (offset, byte) in bytes.iter().enumerate() {
            if in_string {
                if escaped {
                    escaped = false;
                } else if *byte == b'\\' {
                    escaped = true;
                } else if *byte == b'"' {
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
        let end = end?;
        let flat: String = std::iter::once('#')
            .chain(bracketed[..=end].chars())
            .filter(|c| !c.is_whitespace())
            .collect();
        if flat == "#[cfg(test)]" {
            same_line_gate = true;
        }
        rest = &bracketed[end + 1..];
    }
    let trimmed = rest;
    if !(trimmed.starts_with("fn ")
        || trimmed.starts_with("pub")
        || trimmed.starts_with("const ")
        || trimmed.starts_with("unsafe ")
        || trimmed.starts_with("async "))
    {
        return None;
    }
    let (before, after) = trimmed.split_once("fn ")?;
    // `before` must be qualifiers only: strip one balanced `pub(…)`
    // span (whitespace-tolerant: `pub (crate)` compiles), then every
    // remaining token must be a plain qualifier.
    let mut qualifiers = before.to_string();
    let mut search = 0;
    let mut span = None;
    while let Some(rel) = qualifiers[search..].find("pub") {
        let at = search + rel;
        let bytes = qualifiers.as_bytes();
        let boundary =
            |side: Option<u8>| side.is_none_or(|b| !(b.is_ascii_alphanumeric() || b == b'_'));
        let before_ok = boundary(at.checked_sub(1).and_then(|i| bytes.get(i).copied()));
        let after_pub = &qualifiers[at + 3..];
        let gap = after_pub.len() - after_pub.trim_start().len();
        if before_ok
            && boundary(after_pub.as_bytes().first().copied())
            && after_pub[gap..].starts_with('(')
        {
            span = Some((at, gap));
            break;
        }
        search = at + 3;
    }
    if let Some((start, gap)) = span {
        let tail = &qualifiers[start + 3 + gap..];
        let mut depth = 0;
        let mut end = None;
        for (offset, ch) in tail.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(offset + 1);
                        break;
                    }
                }
                _ => {}
            }
        }
        qualifiers.replace_range(start..start + 3 + gap + end?, " ");
    }
    if !qualifiers
        .split_whitespace()
        .all(|token| matches!(token, "pub" | "const" | "unsafe" | "async"))
    {
        return None;
    }
    let name: String = after
        .chars()
        .take_while(|ch| ch.is_alphanumeric() || *ch == '_')
        .collect();
    if name.is_empty() {
        return None;
    }
    let rest = after[name.len()..].trim_start();
    if !(rest.starts_with('(') || rest.starts_with('<')) {
        return None;
    }
    Some((name, before.contains("pub"), same_line_gate))
}

/// Whether `word` occurs in `text` as a whole Rust identifier.
fn contains_rust_word(text: &str, word: &str) -> bool {
    let mut rest = text;
    while let Some(found) = rest.find(word) {
        let boundary = |side: Option<char>| side.is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
        let before = rest[..found].chars().next_back();
        let after = rest[found + word.len()..].chars().next();
        if boundary(before) && boundary(after) {
            return true;
        }
        rest = &rest[found + word.len()..];
    }
    false
}

/// Strip one whole-word keyword from the front of `text`.
fn strip_rust_word<'a>(text: &'a str, word: &str) -> Option<&'a str> {
    let tail = text.strip_prefix(word)?;
    if tail
        .chars()
        .next()
        .is_some_and(|c| c.is_alphanumeric() || c == '_')
    {
        return None;
    }
    Some(tail)
}

/// Read a Rust path (`ident`, `self::x::Y`, `::x::Y`) from the front
/// of `text`: the path plus the remainder, or `None`. Gaps around
/// `::` compile (`self :: Y`, comments blank to spaces upstream),
/// so segment joints skip whitespace -- but only across a real
/// `::`, never between bare tokens. A `r#`-quoted segment
/// (`r#AnchorMaps`) denotes its bare name.
fn read_rust_path(text: &str) -> Option<(String, &str)> {
    let mut rest = text.strip_prefix("::").map(str::trim_start).unwrap_or(text);
    let mut path = String::new();
    loop {
        // Raw identifier: `r#` (adjacent -- a gap is the ident `r`
        // followed by an attribute) plus the quoted name, which
        // denotes the bare ident.
        if rest.starts_with('r') && rest[1..].starts_with('#') {
            rest = &rest[1..];
            while rest.starts_with('#') {
                rest = &rest[1..];
            }
        }
        let name: String = rest
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        if name.is_empty() || name.chars().next().is_some_and(|c| c.is_numeric()) {
            return None;
        }
        path.push_str(&name);
        rest = &rest[name.len()..];
        let joint = rest.trim_start();
        if let Some(tail) = joint.strip_prefix("::") {
            path.push_str("::");
            rest = tail.trim_start();
        } else {
            return Some((path, rest));
        }
    }
}

/// Skip one balanced `<…>` span (generic params) from the front of
/// `text`: the remainder, or `None` when unbalanced.
fn skip_rust_generics(text: &str) -> Option<&str> {
    let mut depth = 0i32;
    for (offset, byte) in text.bytes().enumerate() {
        match byte {
            b'<' => depth += 1,
            b'>' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&text[offset + 1..]);
                }
            }
            _ => {}
        }
    }
    None
}
