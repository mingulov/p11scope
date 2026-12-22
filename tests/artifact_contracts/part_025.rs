
#[test]
fn owner_ledger_mentions_are_all_classified() {
    let (ledger_surface, entries) = owner_ledger_load();
    let recorded: Vec<&str> = ledger_surface.iter().map(String::as_str).collect();
    // As in the ledger generator: a file split out of a recorded surface
    // file is read as part of it.
    let read_files: Vec<(String, String)> = owner_ledger_surface()
        .into_iter()
        .map(|path| (split_sources::named_owner(&path, &recorded), path))
        .collect();
    let mut files: Vec<String> = read_files.iter().map(|(owner, _)| owner.clone()).collect();
    files.sort();
    files.dedup();
    assert!(!files.is_empty(), "ledger surface must not be empty");
    assert_eq!(
        ledger_surface, files,
        "ledger surface drifted; regenerate with scripts/generate-owner-rule-ledger.py write"
    );
    let mut found: std::collections::BTreeMap<(String, String), usize> =
        std::collections::BTreeMap::new();
    let mut found_sent: std::collections::HashMap<(String, String), String> =
        std::collections::HashMap::new();
    for (owner, path) in &read_files {
        // `src/cli.rs` reads through the split-aware helper, exactly
        // like the ledger generator: split children (test modules
        // included) keep their sentences under the facade file.
        let text = if path == "src/cli.rs" {
            split_sources::read(path).to_string()
        } else {
            read(path)
        };
        let segs = if path.ends_with(".rs") {
            owner_ledger_rs_segments(&text)
        } else {
            owner_ledger_text_segments(&text)
        };
        for (seg_text, _line) in segs {
            for sent in owner_ledger_sentences(&seg_text) {
                if owner_ledger_triggers(&sent).is_empty() {
                    continue;
                }
                let sha = owner_ledger_sha256(&sent);
                let key = (owner.clone(), sha);
                *found.entry(key.clone()).or_insert(0) += 1;
                found_sent.entry(key).or_insert(sent);
            }
        }
    }
    let mut ledgered: std::collections::BTreeMap<(String, String), i64> =
        std::collections::BTreeMap::new();
    let mut ledger_sent: std::collections::HashMap<(String, String), String> =
        std::collections::HashMap::new();
    for e in &entries {
        assert!(
            [
                "describes-a-mode",
                "known-issue-fact",
                "not-advice",
                "known-later"
            ]
            .contains(&e.category.as_str()),
            "bad ledger category {}:{} {}",
            e.file,
            e.sha256,
            e.category
        );
        assert!(
            !e.reason.trim().is_empty() && !e.reason.contains('\n'),
            "ledger reason must be a non-empty one-liner {}:{}",
            e.file,
            e.sha256
        );
        assert!(
            files.contains(&e.file),
            "ledger entry file not in surface {}",
            e.file
        );
        assert!(e.line >= 0, "ledger line must be nonnegative {}", e.file);
        assert!(e.count >= 1, "ledger count must be positive {}", e.file);
        assert!(
            e.sha256.len() == 64 && e.sha256.bytes().all(|b| b.is_ascii_hexdigit()),
            "ledger sha256 must be 64 hex chars {}",
            e.file
        );
        assert_eq!(
            owner_ledger_sha256(&e.sentence),
            e.sha256,
            "ledger sha256 must hash its sentence {}",
            e.file
        );
        assert!(
            !e.sentence.trim().is_empty(),
            "ledger sentence empty {}",
            e.file
        );
        let recomputed: Vec<String> = owner_ledger_triggers(&e.sentence)
            .into_iter()
            .map(str::to_string)
            .collect();
        assert_eq!(
            e.triggers, recomputed,
            "ledger triggers must match the sentence in canonical order {}:{}",
            e.file, e.sha256
        );
        let key = (e.file.clone(), e.sha256.clone());
        assert!(
            ledgered.insert(key.clone(), e.count).is_none(),
            "duplicate ledger key {}:{}",
            e.file,
            e.sha256
        );
        ledger_sent.insert(key, e.sentence.clone());
    }
    let mut unlisted = Vec::new();
    for (key, n) in &found {
        let m = ledgered.get(key).copied().unwrap_or(0);
        if *n as i64 > m {
            unlisted.push(format!(
                "{} {} x{}: {}",
                key.0,
                &key.1[..16],
                *n as i64 - m,
                found_sent.get(key).map(String::as_str).unwrap_or("?")
            ));
        }
    }
    let mut stale = Vec::new();
    for (key, m) in &ledgered {
        let n = found.get(key).copied().unwrap_or(0);
        if *m > n as i64 {
            stale.push(format!(
                "{} {} x{}: {}",
                key.0,
                &key.1[..16],
                m - n as i64,
                ledger_sent.get(key).map(String::as_str).unwrap_or("?")
            ));
        }
    }
    unlisted.truncate(10);
    stale.truncate(10);
    assert!(
        unlisted.is_empty() && stale.is_empty(),
        "owner-rule ledger drift (reword advice, then regenerate):\nunlisted:\n{}\nstale:\n{}",
        unlisted.join("\n"),
        stale.join("\n")
    );
}

#[test]
fn owner_ledger_flags_planted_bypass_samples() {
    let (_surface, entries) = owner_ledger_load();
    for sample in OWNER_LEDGER_PLANTS {
        let trigs = owner_ledger_triggers(sample);
        assert!(!trigs.is_empty(), "plant must carry triggers: {sample:?}");
        let sha = owner_ledger_sha256(sample);
        assert!(
            !entries.iter().any(|e| e.sha256 == sha),
            "plant must be unlisted (red): {sample:?}"
        );
    }
}

/// KI-41: the claim registry must carry the corrected split (v0.7.1 never
/// recycled loader slots on kernels without time namespaces; it did bind
/// native per-caller shapes), matching the known-limitations prose.
/// KI-41 is fixed in 0.8.0, so the prose states the past-tense split plus
/// the fix sentence.
#[test]
fn ki41_registry_matches_corrected_split() {
    let kl = read("docs/known-limitations.md");
    assert!(
        kl.contains("freed loader-arm slots were not reused")
            && kl.contains(
                "Fixed in 0.8.0: absent time-namespace files compare as one shared clock origin"
            ),
        "KI-41 docs must state the fixed split (slots were not reused; absent files compare)"
    );
    let reg = read("scripts/claim-attribution.json");
    assert!(
        !reg.contains("v0.7.1 bound these shapes"),
        "KI-41 registry must not reuse the uncorrected comparison"
    );
    assert!(
        reg.contains("v0.7.1 never recycled slots and bound native callers"),
        "KI-41 registry must carry the corrected split"
    );
}

/// The strict and lenient pipelines reduce markup identically on
/// every input shape the mirror checks (shared vectors with
/// matrix.py, including the refusal-kind table).
#[test]
fn keyops_process_line_pins_edge_cases() {
    for (raw, want) in [
        ("- Hello `code`!", "Hello code!"),
        ("## Head Words", "Head Words"),
        ("> Quoted Text", "Quoted Text"),
        ("1. First Item", "First Item"),
        ("[text](https://example.invalid/u)", "text"),
        ("![alt](img.png) tail", "alt tail"),
        ("[unclosed", "[unclosed"),
        ("[a](u1) and [b](u2)", "a and b"),
        ("`a|b` kept", "a|b kept"),
        ("a_b stays", "a_b stays"),
        ("[[a]](u)", "[[a]](u)"),
        ("[a](u)v", "av"),
        ("[no new](x(y)z) tail", "no new tail"),
        ("[t][r] kept", "[t][r] kept"),
        ("", ""),
        ("   ", ""),
        ("A – B — C", "A – B — C"),
        ("`` `x` ``", " `x` "),
        ("`a``b`", "a``b"),
        ("``a``b`c`", "abc"),
        ("a\tb", "a\tb"),
    ] {
        assert_eq!(
            keyops_process_line(raw, 0, "vectors", true),
            want,
            "process {raw:?}"
        );
    }
    for (raw, want) in [
        ("A – B — C", "a - b - c"),
        ("MiXeD  SpAce", "mixed space"),
        ("µM", "µm"),
        ("a…b", "a…b"),
        ("ﬁﬁ", "ﬁﬁ"),
        ("", ""),
    ] {
        assert_eq!(keyops_normalize_tail(raw), want, "tail {raw:?}");
    }
    // Strict row pipeline (what the generator feeds the strict
    // needles through): structure stripped, code stripped, links
    // reduced, no refusals.
    for (raw, want) in [
        ("- **Bold** kept", "**bold** kept"),
        ("[t](u) tail", "t tail"),
        ("1–2 stayed", "1-2 stayed"),
        ("`Code` kept", "code kept"),
        ("[t][r] tail", "t tail"),
        ("[edges][e] tail", "edges tail"),
        ("[t] tail", "t tail"),
        ("[no new](x(y)z) tail", "no new tail"),
        ("No <em>new</em> options", "no new options"),
        ("a <manifest.json> b", "a <manifest.json> b"),
    ] {
        assert_eq!(keyops_normalize_row(raw), want, "row {raw:?}");
    }
    // Stream link reduction (all forms, unconditional).
    for (raw, want) in [
        ("[t](u)", "t"),
        ("[t](a(b)c)", "t"),
        ("[a](u1) and [b](u2)", "a and b"),
        ("[t][r]", "t"),
        ("[t][]", "t"),
        ("[edges][label]", "edges"),
        ("[edges][]", "edges"),
        ("[t]", "t"),
        ("[[a]](u)", "[a](u)"),
        ("callers[]", "callers"),
        ("![a](u)", "a"),
        ("a [t multi](u) b", "a t multi b"),
        ("[unclosed", "[unclosed"),
        ("no brackets", "no brackets"),
    ] {
        assert_eq!(
            keyops_reduce_links_stream(raw),
            want,
            "stream-reduce {raw:?}"
        );
    }
    // Lenient word stream (one mechanical transform, shared with
    // matrix.py): NFKC, typo folds, lowercase, rule-4 spacing.
    for (raw, want) in [
        ("Hello,  WORLD!", "hello world"),
        ("it’s well–known—done.", "it's well-known-done"),
        ("a\u{a0}b\u{2009}c", "a b c"),
        ("x\u{2010}y\u{2011}z", "x-y-z"),
        ("“quoted” ‘s’", "quoted s"),
        ("[t](u) and [a][b] left", "t and a b left"),
        ("a*b_c|d\\e<f>g", "ab c d e f g"),
        ("`code` up–low µs", "code up-low s"),
        ("ﬁﬁ … Ａ", "fifi a"),
        ("MiXeD\tSpace\nLines", "mixed space lines"),
        ("ß İ", "i"),
        ("don't stop-believin' 99", "don't stop-believin 99"),
        ("", ""),
        ("   ", ""),
        ("- **Bold** kept", "- bold kept"),
        ("`a|b` kept", "a b kept"),
        ("[t][r] tail", "t r tail"),
        ("[a](b(c))", "a"),
        ("[a]()", "a"),
        ("a](b", "a b"),
        ("a <b", "a b"),
        ("[^1]: hi", "1 hi"),
        ("<a ](b>c) d>", "c d"),
        ("[edges][e]", "edges e"),
        ("[t][]", "t"),
        ("[a][b c]", "a b c"),
        ("[t][r", "t r"),
        ("a][b", "a b"),
        ("[a][e](f)", "a e"),
        ("a~b", "a b"),
        ("a`b`c", "abc"),
        ("a < b\nc > d", "a b c d"),
        ("<a id=\"x\"></a>", ""),
        ("<!-- x --> y", "-- x -- y"),
        ("<file> ok", "file ok"),
        ("<EM>x</EM>", "x"),
        ("</em> ok", "ok"),
        ("a < b", "a b"),
        ("x > y", "x y"),
        ("<!-- x\ny -->", "-- x y --"),
    ] {
        assert_eq!(keyops_lenient_word_stream(raw), want, "word stream {raw:?}");
    }
    // Lenient row pipeline (entry point used at generation time).
    for (raw, want) in [
        ("- **Bold** kept", "bold kept"),
        ("`a|b` kept", "a b kept"),
        ("[t][r] tail", "t r tail"),
        ("[edges][e] tail", "edges e tail"),
        ("`a_b` kept", "a b kept"),
    ] {
        assert_eq!(
            keyops_normalize_row_lenient(raw),
            want,
            "lenient row {raw:?}"
        );
    }
    // Strict refusal-kind table: every input below must panic with
    // its typed kind (shared with matrix.py).
    for (raw, kind) in [
        ("a<b", "HTML_TAG"),
        ("a<?x?>b", "HTML_TAG"),
        ("a<x", "HTML_TAG"),
        ("a&#99;b", "HTML_ENTITY"),
        ("a*b", "EMPHASIS"),
        ("a[^b", "FOOTNOTE"),
        ("a|b", "TABLE"),
        ("a\\b", "ESCAPE"),
        ("`a\x01b`", "NON_ASCII"),
        ("a\x7fb", "NON_ASCII"),
        ("a\u{200b}b", "NON_ASCII"),
        ("`a\u{200b}b`", "NON_ASCII"),
        ("a\u{430}b", "NON_ASCII"),
        ("`a\u{430}b`", "NON_ASCII"),
        ("a…b", "NON_ASCII"),
        ("`a…b`", "NON_ASCII"),
        ("`unclosed", "UNCLOSED_CODE_SPAN"),
        ("> > deep", "NESTED_QUOTE"),
        ("- - - - - - - - - x", "NESTING_OVER_CAP"),
    ] {
        let result = std::panic::catch_unwind(|| keyops_process_line(raw, 0, "vectors", true));
        match result {
            Ok(out) => panic!("refusal {kind} did not fire for {raw:?} (got {out:?})"),
            Err(payload) => {
                let msg = payload
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
                    .unwrap_or_default();
                assert!(
                    msg.contains(&format!("REFUSAL kind={kind}")),
                    "refusal {raw:?}: want kind={kind}, got {msg:?}"
                );
            }
        }
    }
    // Lenient refusal pre-pass (fix16-17, shared with matrix.py):
    // "kind:line" of the first offense, or "" when clean. Text
    // segments only: code, fences and comments never refuse.
    for (raw, want) in [
        ("[t](u)", ""),
        ("[t](a(b))", ""),
        ("[t](u) tail", ""),
        ("[t](a\\b)", "link:1"),
        ("[t](<a)b>)", "link:1"),
        ("[t](u \"t\")", "link:1"),
        ("[t](u 't')", "link:1"),
        ("[t](u", "link:1"),
        ("[t](a\\(b)", "link:1"),
        ("[t](u \"t (p\")", "link:1"),
        ("line1\n[t](a\"b)\nx", "link:2"),
        ("a < b > c", ""),
        ("<em>x</em>", ""),
        ("<em title=\"x\">y</em>", "tag:1"),
        ("<a href='u'>x</a>", "tag:1"),
        ("<a id=\"x\"></a>", ""),
        ("<a name=\"y\"></a>", ""),
        ("x\n<a id=\"q\"></a>\n[t](a\"b)", "link:3"),
        ("<!-- c --> x", "comment:1"),
        ("<!-- a\"b\" --> x", "comment:1"),
        ("<em\nx>y", ""),
        ("<em title=\"a\nb\">x", "tag:1"),
        ("<em title=\"x", ""),
        ("<b title=\"q\">x</b>\n[t](a\"b)", "tag:1"),
        ("[t](a\"b)\n<em title=\"q\">x", "link:1"),
        ("`[t](a\"b)`", ""),
        ("```\n[t](a\"b)\n```", ""),
        ("<!-- [t](a\"b) -->", ""),
        ("`x` [t](a\"b)", "link:1"),
        ("<em\nclass=x>y</em>\nz [t](a\"b)", "link:3"),
        ("<file title=\"x\">y", ""),
        ("x](u)", ""),
        ("x](a\"b)", ""),
        ("<!-- c -->", ""),
        ("<!-- x\ny\n-->\nz [t](a\"b)", "link:4"),
        ("a <!-- x --!> b", "comment:1"),
        ("<!-- ` -->\nok", ""),
        ("`a <!-- b`", "comment:1"),
        ("a --> b", "comment:1"),
        ("<!-- open\nno close", "comment:1"),
        ("<!--\n<!-- n\n-->\nok", "comment:1"),
        ("```\n<!-- x -->\n```\nok", ""),
        ("  <!-- x -->", "comment:1"),
        ("<!-- x --> tail", "comment:1"),
        ("`x\n<!-- y\n-->\nz`", "comment:2"),
        ("<!-- <!-- -->", "comment:1"),
        ("<!-- a --> b -->", "comment:1"),
        ("[x]: <em title=\"q\">\nnext", "tag:1"),
        ("[x]: [y](a\"b)\nnext", "link:1"),
        ("```\ncode\n```\nok", ""),
        ("```rust\ncode\n```\nok", ""),
        ("~~~\ncode\n~~~\nok", ""),
        ("~~~info\ncode\n~~~\nok", ""),
        (
            "~~~\nsome visible code\n~~~ claim here\nafterwards",
            "fence:3",
        ),
        ("```\ncode\n``` tail\nok", "fence:3"),
        ("```\ncode\n````\nok", "fence:3"),
        ("````\ncode\n```\nmore\n````", "fence:3"),
        ("```\ncode\n~~~\nmore\n```", "fence:3"),
        ("```rust tail\ncode\n```", "fence:1"),
        ("```\ncode", "fence:1"),
        ("```  \ncode\n```", ""),
        ("```\ncode\n```   \nok", ""),
        ("[x]: /u \"t\"\nnext", ""),
    ] {
        let got = keyops_lenient_refusal_scan(raw)
            .map(|(kind, line)| format!("{kind}:{line}"))
            .unwrap_or_default();
        assert_eq!(got, want, "refusal scan {raw:?}");
    }
    // Whole-file lenient stream (fix17, shared with matrix.py):
    // lexing, defined labels, validated refdefs, code fidelity.
    for (raw, want) in [
        (
            "[x]: https://example.invalid/u\nnext",
            "x https example invalid u next",
        ),
        (
            "[x]: not a dest with spaces\nnext",
            "x not a dest with spaces next",
        ),
        ("[a]: <u> \"t\"\nnext", "a t next"),
        ("[]: x", "x"),
        ("[t][r] tail\n[r]: /u\n", "t tail r u"),
        ("[t][r] tail", "t r tail"),
        ("[t][R R]\n[r  r]: /u\n", "t r r u"),
        ("[t][] tail", "t tail"),
        ("a `b` c", "a b c"),
        ("a`b`c", "abc"),
        ("`<pid>` ok", "pid ok"),
        ("`[t](u)` ok", "t u ok"),
        ("```\n[t](u)\n```\nok", "t u ok"),
        ("~~~\n<x>\n~~~\nok", "x ok"),
        ("```\n[t](u)", "t u"),
        ("a <!-- c --> b", "a -- c -- b"),
        ("a <!-- x\ny --> b", "a -- x y -- b"),
        ("a <!-- x\ny", "a -- x y"),
        ("`<!-- x -->` y", "-- x -- y"),
        ("<a id=\"x\"></a>\nnext", "next"),
        ("```rust\ncode\n```\nnext", "rust code next"),
        ("[a](x\ny) tail", "a tail"),
        ("[a](x`y`) tail", "a xy tail"),
        ("a](b", "a b"),
        ("[^1]: hi", "1 hi"),
        ("a `x\ny` b", "a x y b"),
        ("The `\n<pid>\n` is used.", "the pid is used"),
        ("`unclosed\nnext", "unclosed next"),
        ("`open\n```\ncode\n```\ntail", "open code tail"),
        ("`open\n\ntail", "open tail"),
        ("`x\n[y]: u\nz`", "x y u z"),
        ("a `b` <!-- c --> d", "a b -- c -- d"),
        ("`a*b` ok", "a b ok"),
        ("`cl*ass` ok", "cl ass ok"),
        ("<!-- c -->", ""),
        ("<!-- x\ny -->\ntail", "tail"),
        ("`a <!-- b`", "a -- b"),
        ("<!-- open\ntail", "-- open tail"),
        ("x\n<!-- c -->\ny", "x y"),
        ("<!-- ` -->\nok", "ok"),
        ("[lbl]: /dest/path\nnext", "lbl dest path next"),
        ("~~~\ncode\n~~~\nok", "code ok"),
        ("```  \ncode\n```", "code"),
        ("```\ncode\n````\nmore", "code more"),
        ("```rust\ncode", "rust code"),
        ("head\n[x]: /u\ntail", "head x u tail"),
    ] {
        assert_eq!(
            keyops_lenient_process_text(raw),
            want,
            "file stream {raw:?}"
        );
    }
}

/// Static self-check (Devin #1, fix17 derivation): every lenient
/// needle is the file pipeline of its raw sentence (structure
/// stripped, code kept), carries plain prose words only (word
/// alphabet, no leading bullet hyphen), and sits at the same
/// index as its strict row (positional correspondence).
#[test]
fn lenient_needles_are_plain_prose_words() {
    assert_eq!(
        KEYOPS_FORBIDDEN_LENIENT.len(),
        KEYOPS_FORBIDDEN.len(),
        "lenient/strict row count skew"
    );
    assert_eq!(
        KEYOPS_FORBIDDEN_LENIENT.len(),
        KEYOPS_LENIENT_RAW.len(),
        "lenient/raw row count skew"
    );
    for ((lrow, nrow), raw) in KEYOPS_FORBIDDEN_LENIENT
        .iter()
        .zip(KEYOPS_FORBIDDEN.iter())
        .zip(KEYOPS_LENIENT_RAW.iter())
    {
        assert_eq!(
            keyops_normalize_row_lenient(raw),
            lrow.text,
            "row {} is not the file pipeline of its raw sentence",
            lrow.id
        );
        assert_eq!(
            lrow.id.replace('L', "N"),
            nrow.id,
            "lenient/strict id skew at {}",
            lrow.id
        );
        let first = lrow.text.split_whitespace().next().unwrap_or("");
        assert!(
            first != "-",
            "row {} starts with a bullet hyphen: {:?}",
            lrow.id,
            lrow.text
        );
        assert!(
            lrow.text.chars().all(|c| c.is_ascii_lowercase()
                || c.is_ascii_digit()
                || c == ' '
                || c == '\''
                || c == '-'),
            "row {} is not plain prose words: {:?}",
            lrow.id,
            lrow.text
        );
    }
    // Pinned known duplicate (Devin fix14 #5, GLM fix15 NB5): L05
    // and L06 normalize to the same words (deterministic first-match
    // attribution); any OTHER duplicate pair fails loudly.
    let mut seen = std::collections::HashMap::new();
    for lrow in KEYOPS_FORBIDDEN_LENIENT {
        if let Some(prev) = seen.insert(lrow.text, lrow.id) {
            let mut pair = [prev, lrow.id];
            pair.sort_unstable();
            assert_eq!(pair, ["L05", "L06"], "new duplicate lenient needle pair");
        }
    }
}

/// Static self-check (fix14 loop rule): the lenient word-stream
/// normalizer region is pinned exactly -- FNV-1a hash over the
/// executable code (comments free, strings blanked), plus a
/// construct/IO denylist, exact delimiter-literal counts, the
/// string multiset, exact branch/operator token counts, and the
/// required stage markers. Any re-added parsing, IO, branch, or
/// operator swap breaks loudly; legit region edits re-pin the
/// hash explicitly at regen (single source: gen.py).
#[test]
fn lenient_normalizer_has_no_construct_branches() {
    let text = read("tests/artifact_contracts.rs");
    let start = text
        .find("// LENIENT-NORMALIZER-BEGIN")
        .expect("normalizer begin marker");
    let end = text
        .find("// LENIENT-NORMALIZER-END")
        .expect("normalizer end marker");
    assert!(start < end, "normalizer markers out of order");
    let region = &text[start..end];
    // Executable code only: blank string literals (collected
    // separately), then strip line comments.
    let mut strings = Vec::new();
    let mut code = String::with_capacity(region.len());
    let mut chars = region.chars().peekable();
    let mut in_string = false;
    let mut current = String::new();
    while let Some(ch) = chars.next() {
        if in_string {
            if ch == '\\' {
                current.push(ch);
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            } else if ch == '"' {
                strings.push(std::mem::take(&mut current));
                in_string = false;
                code.push('§');
            } else {
                current.push(ch);
            }
        } else if ch == '"' {
            in_string = true;
        } else {
            code.push(ch);
        }
    }
    assert!(!in_string, "unterminated string in normalizer region");
    let code: String = code
        .lines()
        .map(|line| line.split("//").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");
    for banned in [
        "strip_structure",
        "split_code_spans",
        "reduce_links",
        "process_line",
        "process_fence",
        "detect_refusals",
        "check_charset",
        "has_entity",
        "has_emphasis",
        "is_anchor",
        "is_hrule",
        "is_ref_def",
        "ordered_rest",
        "normalize_tail",
        "normalize_row",
        "release_span",
        "fence",
        "comment",
        "anchor",
        "hrule",
        "emphasis",
        "footnote",
        "html",
        "entity",
        "table",
        "escape",
        "quote",
        "bullet",
        "heading",
        "bracket",
        "markdown",
        "```",
        "~~",
        "__",
        "refusal",
        "refuse",
        "Refusal",
        "panic",
        "assert",
        "fs::",
        "read(",
        "print",
        "eprint",
        "format",
        "write",
        "expect",
        "unwrap",
        "todo",
        "unimplemented",
        "unreachable",
        "include",
        "env",
        "process",
        "Command",
        "to_string",
        "to_owned",
        "find",
        "rfind",
        "position",
        "contains",
        "ends_with",
        "strip_prefix",
        "strip_suffix",
        "split_once",
        "replace",
        "trim",
        "match_indices",
    ] {
        assert!(
            !code.contains(banned),
            "lenient normalizer mentions banned construct {banned:?}"
        );
    }
    for (literal, count) in [
        ("']'", 6),
        ("'['", 3),
        ("'('", 2),
        ("')'", 1),
        ("'<'", 1),
        ("'>'", 3),
        ("'*'", 1),
        // Zero pins (fix18): `_`/`~` fold instead of joining and
        // `!` left the tag shape; re-adding any breaks loudly.
        ("'_'", 0),
        ("'~'", 0),
        ("'`'", 1),
        ("'-'", 1),
        ("':'", 1),
        ("'/'", 2),
        ("'!'", 0),
        ("'\\n'", 3),
        ("'\\''", 1),
        ("' '", 2),
        ("'\\t'", 2),
        ("'\\r'", 2),
        ("'\\x0c'", 2),
    ] {
        assert_eq!(
            code.matches(literal).count(),
            count,
            "lenient normalizer literal count drifted for {literal:?}"
        );
    }
    // Branch/operator token counts (Devin fix15 NB4): any added
    // branch, early return, or operator swap breaks loudly.
    for (token, count) in [
        ("starts_with", 2),
        ("return", 8),
        ("if", 21),
        ("while", 9),
        ("for", 3),
        ("loop", 0),
        ("match", 3),
        ("&&", 19),
        ("||", 11),
        ("==", 26),
        ("!=", 8),
        ("?", 0),
    ] {
        assert_eq!(
            code.matches(token).count(),
            count,
            "lenient normalizer token count drifted for {token:?}"
        );
    }
    let mut got: Vec<&str> = strings.iter().map(|s| s.as_str()).collect();
    got.sort_unstable();
    assert_eq!(
        got,
        vec![
            " ",
            " ",
            "[^",
            "a",
            "b",
            "blockquote",
            "br",
            "caption",
            "cite",
            "code",
            "col",
            "colgroup",
            "dd",
            "del",
            "details",
            "dfn",
            "div",
            "dl",
            "dt",
            "em",
            "figcaption",
            "figure",
            "footer",
            "h1",
            "h2",
            "h3",
            "h4",
            "h5",
            "h6",
            "header",
            "hr",
            "i",
            "img",
            "ins",
            "kbd",
            "li",
            "main",
            "nav",
            "ol",
            "p",
            "pre",
            "s",
            "section",
            "small",
            "span",
            "strong",
            "sub",
            "summary",
            "sup",
            "table",
            "tbody",
            "td",
            "tfoot",
            "th",
            "thead",
            "tr",
            "u",
            "ul",
        ],
        "lenient normalizer string literals changed: {got:?}"
    );
    // Exact-code pin (Devin fix15 NB4): FNV-1a over the executable
    // code above. Baked at regen; any code edit re-pins it.
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in code.bytes() {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    assert_eq!(
        hash, 0x296f8ed53a3370f8,
        "lenient normalizer code changed (hash drifted to {hash:#x}); re-pin explicitly"
    );
    for required in [
        "fn keyops_lenient_word_stream",
        "fn keyops_strip_link_dests",
        "fn keyops_link_open_at",
        "fn keyops_is_defined_label_close",
        "fn keyops_strip_ref_labels",
        "fn keyops_normalize_ref_label",
        "fn keyops_is_refdef_line",
        "fn keyops_fold_lenient_text",
        "fn keyops_strip_tags",
        "fn keyops_join_markup",
        "fn keyops_scan_dest_close",
        "fn keyops_is_known_tag_at",
        "KEYOPS_KNOWN_TAG_NAMES",
        "fn keyops_scan_tag_close",
        "NFKC_FOLD",
        "TYPO_FOLD",
        "to_lowercase",
    ] {
        assert!(
            code.contains(required),
            "lenient normalizer lost required stage {required:?}"
        );
    }
}

/// Negative control (Devin fix15 NB2): without
/// `KEYOPS_OUTCOME_PATH`, `keyops_fail` panics with the legacy
/// plain-string payload (the hook renders it exactly once). Env
/// save/remove/restore is race-free: the full target never sets
/// the var, and swept runs execute one test per process.
#[test]
fn keyops_fail_ordinary_payload_is_string() {
    let saved = std::env::var_os("KEYOPS_OUTCOME_PATH");
    // SAFETY: the full target never sets this var (remove is a
    // no-op there); swept runs execute one test per process, so no
    // other thread can observe the environment mid-probe.
    unsafe { std::env::remove_var("KEYOPS_OUTCOME_PATH") };
    let result = std::panic::catch_unwind(|| {
        keyops_fail(
            Some("L08"),
            Some("forbidden"),
            "row=L08 (probe)".to_string(),
        )
    });
    if let Some(v) = saved {
        // SAFETY: same single-threaded reasoning as above.
        unsafe { std::env::set_var("KEYOPS_OUTCOME_PATH", v) };
    }
    let payload = result.unwrap_err();
    assert_eq!(
        payload.downcast_ref::<String>().map(String::as_str),
        Some("row=L08 (probe)"),
        "ordinary keyops_fail payload is not the legacy string"
    );
}
