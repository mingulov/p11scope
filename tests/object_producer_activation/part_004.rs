
/// G05/E4 production-wiring pin: the BPF attribute wrappers must delegate
/// to the shared adapters the suite executes — no second inline copy.
/// Comment-proof: prose is stripped before counting, so comments (or
/// strings) naming the adapters cannot satisfy it. The adapter-to-seam edge
/// needs no pin: the G05 tests drive the adapters, so a missing seam
/// call observes zero cells (the disconnect mutant keeps wired seams
/// RED). The BPF wrapper-to-adapter edge itself is host-inexecutable, like
/// every other BPF call edge — this pin requires it textually, and live
/// populated transport (U10) qualifies it end to end.
fn pin_attribute_wrappers_delegate_to_shared_adapters() {
    let stripped = strip_rust_prose(&bpf_source());
    for (wrapper, shared, end) in [
        (
            "fn object_entry_attributes(",
            "adapter_attributes_entry(",
            "fn object_fill_return(",
        ),
        (
            "fn object_emit_get_attributes(",
            "adapter_emit_get_control(",
            "fn owned_start_discard(",
        ),
    ] {
        let body = source_between(&stripped, wrapper, end);
        assert_eq!(
            body.matches(shared).count(),
            1,
            "{wrapper} must delegate to exactly one shared {shared}"
        );
        assert!(
            !body.contains("production_"),
            "{wrapper} must not bypass its adapter with a direct seam call"
        );
    }
    // Exactly one production caller per wrapper: the definition plus the
    // single root call site, counted over stripped code. The attribute
    // emission wrapper keeps one call site in each object copy.
    assert_eq!(
        stripped.matches("object_entry_attributes(").count(),
        2,
        "object_entry_attributes( keeps its single definition plus one root call site"
    );
    for (name, start, end) in [
        (
            "ordinary copy",
            "fn object_return_ordinary(",
            "fn object_return<const JOURNAL: bool, Record: ReturnPayload>(",
        ),
        (
            "generic copy",
            "fn object_return<const JOURNAL: bool, Record: ReturnPayload>(",
            // String-free: the prose stripper removes the `"C"` ABI
            // string, so the full `pub extern` anchor cannot match.
            "fn p11_link_fork_allowed",
        ),
    ] {
        let body = source_between(&stripped, start, end);
        assert_eq!(
            body.matches("object_emit_get_attributes(").count(),
            1,
            "{name} keeps its single attribute-emission call site"
        );
    }
    assert_eq!(
        stripped.matches("object_emit_get_attributes(").count(),
        3,
        "object_emit_get_attributes( keeps its single definition plus one root call site per object copy"
    );
}

/// G05(b) regression: the prose stripper behind the delegation pin must
/// lex every Rust prose form — line/block comments, plain/byte strings,
/// raw strings (`r`, `r#`, `r##`, byte forms) and character literals —
/// so prose naming an adapter never counts as a delegation call. Both
/// directions, reviewer-style: the doctored body below (real delegation
/// removed, the name only in line comments, a valid raw-string literal
/// confusing naive stripping) must count ZERO code occurrences — the
/// naive stripper falsely counted one — while the same prose next to a
/// real delegation call must count exactly one.
#[test]
fn strip_rust_prose_handles_raw_string_prose() {
    // Every prose form naming the adapter strips to zero on its own.
    // (Outer literals use extra hashes so fixture delimiters survive.)
    for (name, prose) in [
        ("line comment", "// adapter_attributes_entry(\n"),
        (
            "line comment with quote",
            "// \" adapter_attributes_entry(\n",
        ),
        ("block comment", "/* adapter_attributes_entry( */"),
        (
            "nested block comment",
            "/* outer /* adapter_attributes_entry( */ still comment */",
        ),
        ("string", "\"adapter_attributes_entry(\""),
        (
            "string with escapes",
            "\"quote \\\" adapter_attributes_entry(\"",
        ),
        ("raw string", "r\"adapter_attributes_entry(\""),
        (
            "raw string with quotes",
            r##"r#"say "hi" adapter_attributes_entry(" y"#"##,
        ),
        (
            "r-hash string with stray quote",
            r##"r#"prefix " suffix"#"##,
        ),
        (
            "r-double-hash string",
            r###"r##"contains "# but adapter_attributes_entry(" inside"##"###,
        ),
        ("byte string", "b\"adapter_attributes_entry(\""),
        (
            "raw byte string",
            r##"br#"adapter_attributes_entry(" with " quote"#"##,
        ),
        (
            "block opener inside raw string",
            r##"r#"/* adapter_attributes_entry(" */"#"##,
        ),
    ] {
        let stripped = strip_rust_prose(prose);
        assert!(
            !stripped.contains("adapter_attributes_entry("),
            "{name} must strip, got {stripped:?}"
        );
    }
    // Characters strip; lifetimes and code survive.
    assert_eq!(strip_rust_prose("'a'"), " ");
    assert_eq!(strip_rust_prose("b'\\n'"), "b ");
    assert_eq!(strip_rust_prose("'\\u{7}'"), " ");
    assert_eq!(strip_rust_prose("x: &'a u8"), "x: &'a u8");
    assert_eq!(
        strip_rust_prose("fn g<'long>(x: &'long u8) -> bool { 'a' == 97 }"),
        "fn g<'long>(x: &'long u8) -> bool {   == 97 }"
    );
    // RED direction: the reviewer-style doctored body — no delegation
    // call, the name only in line comments, a valid raw string whose
    // interior quote misaligns naive stripping — counts zero.
    let doctored = concat!(
        "fn object_entry_attributes(\n",
        "    ctx: &ProbeContext,\n",
        ") -> bool {\n",
        "    // adapter_attributes_entry(\n",
        "    let _cover = r#\"prefix \" suffix\"#;\n",
        "    // \" adapter_attributes_entry(\n",
        "    true\n",
        "}\n",
    );
    assert_eq!(
        strip_rust_prose(doctored)
            .matches("adapter_attributes_entry(")
            .count(),
        0,
        "the doctored body must count zero delegation calls"
    );
    // GREEN direction: the same prose next to a real delegation call
    // counts exactly one.
    let wired = doctored.replace(
        "    true\n",
        "    adapter_attributes_entry(side, descriptor);\n",
    );
    assert_eq!(
        strip_rust_prose(&wired)
            .matches("adapter_attributes_entry(")
            .count(),
        1,
        "prose plus one real call must count exactly one delegation call"
    );
}

/// G05(b) round-5 regression: both reviewer-reproduced stripper
/// bypasses. (1) The trailing-`#` macro case: `sink!(r""#)` is a
/// COMPLETE raw string followed by a SEPARATE `#` token, at 0/1/2
/// opening hashes; the lexer must match exactly N closing hashes and
/// stop, so the quoted line comment after it still strips as a
/// comment. (2) Raw C strings (`cr#"..."#`) lex as strings, not as
/// prose misaligned by a missed prefix. Both directions: each
/// doctored body (real delegation removed, the name only in prose)
/// counts ZERO, while the same body next to a real delegation call
/// counts exactly one.
#[test]
fn strip_rust_prose_rejects_trailing_hash_and_c_string_bypasses() {
    // Bypass 1, the reviewer's own probe at 0/1/2 opening hashes.
    // Each quoted comment carries exactly the opening hash count, so
    // the N-hash closing delimiter a confused lexer hunts for lands
    // inside the comment and the prose name leaks out as code.
    for (name, literal, comment) in [
        (
            "trailing hash, 0 opening hashes",
            "r\"\"#",
            "// \" adapter_attributes_entry(",
        ),
        (
            "trailing hash, 1 opening hash",
            "r#\"\"##",
            "// \"# adapter_attributes_entry(",
        ),
        (
            "trailing hash, 2 opening hashes",
            "r##\"\"###",
            "// \"## adapter_attributes_entry(",
        ),
    ] {
        let doctored = format!(
            "fn object_entry_attributes(\n    let _ = (ctx, side, layout);\n    macro_rules! sink {{ ($($t:tt)*) => {{}}; }}\n    sink!({literal});\n    {comment}\n    true\n}}\n"
        );
        assert_eq!(
            strip_rust_prose(&doctored)
                .matches("adapter_attributes_entry(")
                .count(),
            0,
            "{name}: doctored body must count zero delegation calls"
        );
        let wired = doctored.replace(
            "    true\n",
            "    adapter_attributes_entry(side, descriptor);\n",
        );
        assert_eq!(
            strip_rust_prose(&wired)
                .matches("adapter_attributes_entry(")
                .count(),
            1,
            "{name}: prose plus one real call must count exactly one"
        );
    }
    // Bypass 2: the name hidden in a raw C string whose interior
    // quote misaligns prefix-blind stripping, plus a quoted comment.
    let doctored = concat!(
        "fn object_entry_attributes(\n",
        "    let _cover = cr#\"prefix \" suffix\"#;\n",
        "    // \" adapter_attributes_entry(\n",
        "    true\n",
        "}\n",
    );
    assert_eq!(
        strip_rust_prose(doctored)
            .matches("adapter_attributes_entry(")
            .count(),
        0,
        "raw C string bypass must count zero delegation calls"
    );
    let wired = doctored.replace(
        "    true\n",
        "    adapter_attributes_entry(side, descriptor);\n",
    );
    assert_eq!(
        strip_rust_prose(&wired)
            .matches("adapter_attributes_entry(")
            .count(),
        1,
        "raw C string prose plus one real call must count exactly one"
    );
    // The name directly inside a raw C string strips on its own.
    assert!(
        !strip_rust_prose(r##"cr#"adapter_attributes_entry("#"##)
            .contains("adapter_attributes_entry("),
        "raw C string content must strip"
    );
}

/// G05(b) round-5 vectors: every string prefix (`"`, `b"`, `c"`,
/// `r"`, `br"`, `cr"`, each raw form at 0/1/2 hashes), raw
/// identifiers, char-vs-lifetime, nested block comments, escapes and
/// unterminated literals (which run to end, failing closed).
#[test]
fn strip_rust_prose_lexes_every_prefix_and_edge() {
    // Every prefix hides the adapter name behind an interior quote
    // (where the form allows one) to catch naive lexing.
    for (name, prose) in [
        ("plain string", "\"adapter_attributes_entry(\""),
        (
            "plain string with escaped quotes",
            "\"say \\\"hi\\\" adapter_attributes_entry(\"",
        ),
        ("byte string", "b\"adapter_attributes_entry(\""),
        (
            "byte string with escapes",
            "b\"a\\\"b\\\\ adapter_attributes_entry(\"",
        ),
        ("c string", "c\"adapter_attributes_entry(\""),
        (
            "c string with escape",
            "c\"a\\0b adapter_attributes_entry(\"",
        ),
        ("raw string", "r\"adapter_attributes_entry(\""),
        (
            "raw 1-hash string with quotes",
            r##"r#"say "hi" adapter_attributes_entry(" y"#"##,
        ),
        (
            "raw 2-hash string with quotes and hashes",
            r###"r##"say "hi" adapter_attributes_entry("# still prose"##"###,
        ),
        ("raw byte string", "br\"adapter_attributes_entry(\""),
        (
            "raw byte 1-hash string with quote",
            r##"br#"say "hi" adapter_attributes_entry("#"##,
        ),
        (
            "raw byte 2-hash string with quote",
            r###"br##"say "hi" adapter_attributes_entry("##"###,
        ),
        ("raw c string", "cr\"adapter_attributes_entry(\""),
        (
            "raw c 1-hash string with quote",
            r##"cr#"say "hi" adapter_attributes_entry("#"##,
        ),
        (
            "raw c 2-hash string with quote",
            r###"cr##"say "hi" adapter_attributes_entry("##"###,
        ),
        (
            "deeply nested block comment",
            "/* a /* b /* adapter_attributes_entry( */ c */ d */",
        ),
        (
            "block comment with strings inside",
            "/* \"adapter_attributes_entry(\" r#\"x\"# */",
        ),
        (
            "line comment after char slash",
            "let c = '/'; // adapter_attributes_entry(\n",
        ),
    ] {
        let stripped = strip_rust_prose(prose);
        assert!(
            !stripped.contains("adapter_attributes_entry("),
            "{name} must strip, got {stripped:?}"
        );
    }
    // Trailing-`#` macro cases: the literal strips to one space and
    // the extra `#` survives as its own token.
    assert_eq!(strip_rust_prose("sink!(r\"\"#);"), "sink!( #);");
    assert_eq!(strip_rust_prose("sink!(r#\"\"##);"), "sink!( #);");
    assert_eq!(strip_rust_prose("sink!(r##\"\"###);"), "sink!( #);");
    // Adjacent literals each strip.
    assert_eq!(strip_rust_prose("r#\"a\"#\"b\""), "  ");
    assert_eq!(strip_rust_prose("br\"a\"cr\"b\""), "  ");
    // Prefix-looking code that is NOT a string survives verbatim.
    assert_eq!(strip_rust_prose("let r#type = 1;"), "let r#type = 1;");
    assert_eq!(strip_rust_prose("let br = 1;"), "let br = 1;");
    assert_eq!(strip_rust_prose("let cry = 1;"), "let cry = 1;");
    assert_eq!(
        strip_rust_prose("let r#match = adapter_attributes_entry(x);"),
        "let r#match = adapter_attributes_entry(x);"
    );
    // Characters strip; lifetimes and `'static` survive.
    assert_eq!(strip_rust_prose("'a'"), " ");
    assert_eq!(strip_rust_prose("b'a'"), "b ");
    assert_eq!(strip_rust_prose("'\\n'"), " ");
    assert_eq!(strip_rust_prose("let q = '\"';"), "let q =  ;");
    assert_eq!(strip_rust_prose("x: &'a u8"), "x: &'a u8");
    assert_eq!(
        strip_rust_prose("fn f<'a>(x: &'a u8) -> &'a u8"),
        "fn f<'a>(x: &'a u8) -> &'a u8"
    );
    assert_eq!(strip_rust_prose("x: &'static str"), "x: &'static str");
    // Escapes close cooked strings exactly: an escaped quote does not
    // end the literal, an escaped backslash does not escape the quote.
    assert_eq!(
        strip_rust_prose("\"a\\\"b\" + adapter_attributes_entry(")
            .matches("adapter_attributes_entry(")
            .count(),
        1
    );
    assert_eq!(
        strip_rust_prose("\"a\\\\\" + adapter_attributes_entry(")
            .matches("adapter_attributes_entry(")
            .count(),
        1
    );
    // Unterminated prose runs to end, failing closed: the name never
    // counts as code.
    assert_eq!(strip_rust_prose("\"adapter_attributes_entry("), " ");
    assert_eq!(strip_rust_prose("r#\"adapter_attributes_entry("), " ");
    assert_eq!(strip_rust_prose("/* adapter_attributes_entry("), "");
}

/// A pure policy test cannot detect a producer that still narrows the
/// captured target word instead of using the full-width finite policy.
#[test]
fn login_user_type_capture_uses_full_width_finite_policy() {
    let stripped = strip_rust_prose(&bpf_source());
    let capture = source_between(
        &stripped,
        "if let Some(value) = capture_scalar(&ctx, semantics.user_type_arg, layout, start) {",
        "if semantics.mechanism_arg != ARG_NONE {",
    );
    assert_eq!(
        capture.split_whitespace().collect::<String>(),
        "start.user_type=finite_login_user_type(value);}",
        "the producer must classify the full captured user type before narrowing"
    );
}

/// G05(b) round-5 stability: the stripped dump of the real BPF source
/// is byte-identical before and after the lexer correction (baseline
/// captured pre-fix: 114413 B, sha256 below). Re-baseline deliberately
/// if `crates/ebpf/src/main.rs` legitimately changes.
/// Re-baselined after the E4 outlined return branches, scalar scope flags,
/// alias-header acquisition and Some-only flags load (safe eight-commit
/// integration through 242ba841): 113589 B, measured with this actual lexer.
/// Re-baselined again for full-width login user-type capture and scalar
/// object-capture globals with constant-layout alias readers; measured with
/// this actual lexer. Request-cell extraction adds one scalar-only global;
/// its source pin is measured with that same executable lexer.
/// The private counter artifact branches are measured with the same lexer;
/// ordinary emitted-object noninterference remains a separate compiled check.
/// The private bank RV cfg stays on its existing line; its conditional
/// re-export is appended. The timing bank proof features share the counts
/// cfg lines. Measured with the unchanged executable lexer.
/// Re-baselined after the return lost-code removal (the halves gap the
/// leader row in place; the dispatcher is a plain tail again) and the
/// timing cfg gates together: 123365 B, sha256 below, measured with
/// this actual lexer.
/// Re-baselined for getter-ABI acquisition bounds, verifier-visible index
/// guards without panic subprograms, and ordinary-base preservation on a
/// refused object join: 123958 B, measured with the unchanged lexer.
/// Re-baselined for the shared birth-marker compile selector and forbidden
/// counter/inventory combination: 124730 B, measured with that same lexer.
/// Re-baselined for the appended private image-bank-proof module cfg;
/// the lexer and existing ordinary-source line positions are unchanged.
/// Re-baselined for the private journal roots: const-generic JOURNAL
/// threading through the entry/return roots, outlined capture with an
/// explicit completion token, and the reason-aware removal wrapper:
/// 131833 B, sha256 below, measured with the unchanged executable lexer.
/// Re-baselined for packet 6.07c on its branch: the T0 KEM entry
/// wrapper (`object_entry_kem` plus the two generic-path KEM skips,
/// the entry-root KEM call and the KEM imports): 133820 B, sha256
/// below, measured with the unchanged executable lexer. (That value
/// was branch-measured, not combined-tree measured.)
/// Re-baselined on the combined tree at pick I-13 (controller
/// ruling): the pin was already stale pre-pick (actual 137641 B vs
/// pinned 132203 B — intervening main.rs changes never re-pinned),
/// and the pick adds exactly the KEM delta above (+1617 stripped B,
/// matching the branch-measured KEM step; stripped diff shows only
/// KEM content): 139258 B, sha256 below, measured with the unchanged
/// executable lexer and reproduced byte-exact by standalone lexing.
/// Re-baselined for the loader hit-transaction series (token/legacy
/// record emission, loader-path selection before ring reservation,
/// serialized admission) and the object_return journal Option-reason
/// migration (c4d87451, 81fef0a2, 4f48d083, f2432aa2): 143211 B,
/// sha256 below, measured with the unchanged executable lexer.
/// Re-baselined for the loader-gate map wiring behind the inactive
/// `p11scope_loader_gate` cfg (32e7dd9a: the gate row/control import
/// and the `LOADER_GATE`/`LOADER_GATE_CTL` maps, its only BPF source
/// change): 143722 B. The old pin still matches the source at
/// 32e7dd9a^ with this same lexer.
/// Re-baselined for the EXEC ticket's PID-scope exclusion (the only BPF
/// source change: `emit_lifecycle` acquires the ticket only when the
/// scope flags lack the PID-filter bit, plus its comment lines): 143780 B,
/// measured with this same lexer; the previous pin matches its parent.
/// Re-baselined for the exec-witness stamp narrowing on top of that
/// exclusion (the only BPF source change: `emit_lifecycle` compiles the
/// ticket out of counter flavors and, in Detailed, stamps it only while
/// short-lived tracking is armed outside aggregate captures, plus its
/// comment lines and the counter-flavor cfg on the helper import):
/// 144104 B, measured with this same lexer on the integrated source.
/// Re-baselined for the async control value flags (the only BPF source
/// change: an unreadable C_AsyncJoin id argument and an OK
/// C_AsyncGetID with a null output pointer set ASYNC_VALUE_UNREADABLE
/// with one evidence bump, plus their comment lines): 144520 B,
/// measured with this same lexer on the integrated source.
/// Re-baselined for the journal READY writer: the exec-root birth call
/// and its declaration widened to the combined
/// `any(p11scope_birth_marker, p11scope_journal_roots)` cfg, +58 stripped
/// B: 144578 B, measured with this same lexer on the integrated source.
/// Re-baselined for the 7.4 register-pair return fix (the only BPF
/// source change: `arg_u64` and `capture_scalar` are `#[inline(always)]`,
/// and every target-word reader closure is the zero-sized `BpfReader`
/// whose always-inlined `WordReader::read_word` method dissolves into
/// the adapter, so no 16-byte `Result` crosses a subprogram boundary;
/// plus its comment lines and the `result_unit_err` allow on the new
/// method): 144504 B, measured with this same lexer on the integrated
/// source.
/// Re-baselined for the outlined GetID return facts (the only BPF source
/// change: the two inlined C_AsyncGetID arms in `capture_return_facts`
/// become one `#[inline(never)] async_get_id_fact` helper with the same
/// four cases, plus its comment lines): 144694 B, measured with this same
/// lexer; the previous pin matches its parent.
/// Re-baselined for the PID-scope birth identity (the only BPF source
/// change: the `PID_START_TICK` witness map and its cfg, the
/// `pid_scope_tgid` helper, and the exec root passing it as the native
/// birth's one argument, plus their comment lines): 145238 B, measured
/// with this same lexer on the integrated source; the previous pin
/// matches its parent.
/// Re-baselined for the kind-7 exit-time mapping summary (the only BPF
/// source change: the `InstanceExitSummary` struct plus remap consts,
/// the `emit_lifecycle` kind-7 arm, the Detailed-only kind selection
/// in the exit hook, and the `p11_instance_exit_summary` declaration):
/// 147609 B, measured with this same lexer on the integrated source;
/// the previous pin matches its parent.
/// Re-baselined for unregistered mechanism id publication (the only BPF
/// source change: `capture_return_facts` publishes a non-member id with
/// its call/error counts flagged `MECHANISM_UNREGISTERED` outside the
/// journal lane when the value fits the portable 32-bit mechanism
/// space, the unsafe-diagnostic entry flags membership misses the same
/// way, and every non-member occurrence bumps
/// `EVIDENCE_UNREGISTERED_MECHANISMS`; plus their comment lines):
/// 148571 B, measured with this same lexer on the integrated source;
/// the previous pin matches its parent.
/// Re-baselined for the run-tree pause token (the only BPF source
/// change: the cgroup arm of `scope_auth` reads the owned child's
/// PID_FILTER row as its generation token instead of returning zero,
/// plus its comment lines and the pause comment on the system arm):
/// 148761 B, measured with this same lexer on the integrated source;
/// the previous pin matches its parent.
/// Re-baselined for the inventory gating (the only BPF source
/// change: the cgroup-arm lookup compiles only for non-inventory
/// builds, plus its comment lines): 148920 B, measured with this
/// same lexer on the integrated source; the previous pin matches its
/// parent.
/// Re-baselined for the inventory-callers exe identity (the only
/// BPF source change: the Callers flavor accepts the exe-identity
/// bit beside one scope while other inventory builds keep exact
/// flag compares, plus their comment lines): 149085 B, measured
/// with this same lexer on the integrated source; the previous pin
/// matches its parent.
/// Re-baselined for the v0.7.0 copyright-header pass (the only BPF
/// source change: one `//! SPDX-FileCopyrightText` line after the
/// SPDX license line; the lexer drops the comment and keeps its
/// newline, so the dump is the previous dump with one more `\n` in
/// its leading run of newlines): 149086 B, measured with this same lexer on the integrated
/// source; the previous pin matches its parent.
/// Re-baselined for the produced/consumed ring cross-check (the only
/// BPF source changes: 7f873bbdd adds the PRODUCED submitted-counter
/// map with its bump helper and the emit-site bumps, and 5af02efc8
/// gives the generic refused-base output closure the same
/// bump-on-success shape, plus their comment lines): 149801 B,
/// measured with this same lexer on the integrated source; the
/// previous pin matches its parent.
/// Re-baselined for the never-active coverage join-refusal silence
/// (the only BPF source changes: the native coverage-cell read plus
/// the shared decision helper and its three gated-arm call sites,
/// with the decision hoisted before the reservation discard, plus
/// their comment lines): 150308 B, measured with this same lexer on
/// the integrated source; the previous pin matches its parent.
/// Re-baselined through the refused-join accounting gate (150775 B at
/// `70556a680`) and the `p11_link_emit_fork` hook timestamp (`745362b51`,
/// +82 B for `ts_ns: unsafe { helpers::bpf_ktime_get_ns() },` plus three
/// comment lines stripped to indentation/newlines): 150857 B, measured
/// with this same lexer on the integrated source; the earlier pins
/// match their parent commits.
/// Re-baselined for the in-place count-only downgrade (the only BPF
/// source change: the SLOT_COUNT_ONLY per-slot switch map with its
/// reader, one switch read per entry path narrowing downgraded calls
/// to count-only, the marker arm guarded to non-count-only calls, and
/// the completed-entry switched bit, plus their comment lines):
/// 152253 B, measured with this same lexer on the integrated source;
/// the previous pin matches its parent.
/// Re-baselined for v0.8.0 keymeta Task 2 length evidence (the only
/// BPF source changes: the journal-gated EVIDENCE_START stash map,
/// the length_return_abandon helper plus its stub, the LENGTH const
/// parameter on p11_return_impl with the abandon arms and the
/// JournalEndLength/JournalEndFull dispatch monomorphizations, and
/// the ReturnPayload::LENGTH const, plus their comment lines):
/// 154859 B, measured with this same lexer on the integrated source;
/// the previous pin matches its parent.
/// Re-baselined for the Task 2 fix round 1 modeled stamp (the only
/// BPF source changes: the `descriptor - 1` stamp into
/// `base.event.target_function` on the object-return 648 path and the
/// `Record::LENGTH && !emitted` stash abandon, plus their comment
/// lines):
/// 155241 B, measured with this same lexer on the integrated source;
/// the previous pin matches its parent.
/// Re-baselined for v0.8.0 keymeta Task 7 (the only BPF source
/// change since the modeled-stamp pin: the `inventory_info` module
/// wiring in main.rs with its FULL-only cfg gate, plus its comment
/// lines):
/// 155307 B, measured with this same lexer on the integrated source;
/// the previous pin matches its parent.
/// Re-baselined for the count-only pairing and arming fixes (the only
/// BPF source changes since the Task 7 pin: `usage_entry` returning
/// the admitted endpoint with `info_entry` reusing it, scope-first
/// `p11_info_return`, the entry-stored count-only bit with stored-bit
/// returns and template continuation, the armed-gate switch read, and
/// the narrowed length-path comment correction, plus their comment
/// lines):
/// 155505 B, measured with this same lexer on the integrated source
/// (BPF counts lane: main.rs comment churn only); the previous pin matches its parent.
/// Re-baselined for the v081 INFO_START exit/exec scrub (the only BPF
/// source changes since the count-only pin: the two
/// `scrub_info_exit` call sites in the exit/exec roots with their
/// FULL-only cfg gates, plus their comment lines — landed in
/// `ca872930f`, pin catching up in fix round 3; the exit call then
/// moved below the affiliation teardown for the hook-order pin, adding
/// three comment lines whose indentation the lexer keeps):
/// 155782 B, measured with this same lexer on the integrated source;
/// the previous pin matches its parent.
/// The same lexer measures 165,743 B after adding the nesting tracker,
/// tail return handling and length relay alongside the INFO_START scrub.
/// 165,754 B since the file is split: one comment line heads each of its
/// 11 parts, and the lexer keeps that line's newline. Nothing else changed.
/// 165,942 B with the single-word loader gate: a slot is acknowledged by its
/// owner only, and each gate transition is one compare-and-swap.
/// 165,899 B without the image-bank prototype: its `mod` line and the cfg
/// and comment above it are gone; no other stripped line changed.
#[test]
fn strip_rust_prose_real_bpf_source_dump_stable() {
    use sha2::{Digest as _, Sha256};
    let stripped = strip_rust_prose(&bpf_source());
    let digest = Sha256::digest(stripped.as_bytes());
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(
        (stripped.len(), hex.as_str()),
        (
            165899,
            "731472e588b739680c81f4006b0077f0a0491c1484e4643592c92f2f757c517c"
        ),
        "stripped BPF dump must stay byte-identical"
    );
}

/// Drive one creation-template vector through the PRODUCTION entry path:
/// the shared `adapter_attributes_entry` the BPF entry adapter calls,
/// programmed with the pair scalars at the row's template args — then the
/// COMPLETE production emission sequence the return root executes, in
/// root order (tail fill, Find emission, Get emission). Returns the side
/// row AFTER the production entry store plus the emitted tail. The
/// harness never writes `side.requested` itself: a missing production
/// entry-store operation observes zero cells here. G05(e): stopping
/// after the tail fill would blind the harness to any construction
/// finalizing request state in a later stage, so the driver runs every
/// stage (Find and Get emissions are trivially true on request vectors,
/// which are neither Find nor Get calls).
#[allow(clippy::type_complexity)]
fn run_production_request_path(
    target: &std::cell::RefCell<adapter::FakeTarget>,
    layout: p11scope_ebpf_common::LinuxLayout,
    action: u8,
    pairs: [(u64, u64); 2],
    template_args: [u8; 4],
) -> (
    p11scope_ebpf_common::object_wire::ObjectStart,
    p11scope_ebpf_common::object_wire::ObjectCallWire,
) {
    use p11scope_ebpf_common::ARG_NONE;
    use p11scope_ebpf_common::object_flow::{
        adapter_attributes_entry, adapter_emit_find, adapter_emit_get_attributes, adapter_tail_fill,
    };
    use p11scope_ebpf_common::object_wire::{
        OBJECT_LAYOUT_ILP32, OBJECT_LAYOUT_LP64, ObjectCallWire,
    };
    let mut row = harness_row(23, action, [5, ARG_NONE]);
    row.template_args = template_args;
    let mut side = p11scope_ebpf_common::object_wire::ObjectStart {
        descriptor_index: 23,
        layout: if layout == p11scope_ebpf_common::LinuxLayout::Lp64 {
            OBJECT_LAYOUT_LP64
        } else {
            OBJECT_LAYOUT_ILP32
        },
        ..Default::default()
    };
    // Argument acquisition is counted at the seam: every call below is
    // a probe register/stack read on BPF.
    let mut fetches = 0u32;
    let mut fetch_arg = |arg: u8| {
        fetches += 1;
        if arg == template_args[0] {
            Some(pairs[0].0)
        } else if arg == template_args[1] {
            Some(pairs[0].1)
        } else if arg == template_args[2] {
            Some(pairs[1].0)
        } else if arg == template_args[3] {
            Some(pairs[1].1)
        } else {
            None
        }
    };
    let (reader, bytes) = adapter::readers(target);
    assert!(
        adapter_attributes_entry(
            Some(&mut side),
            23,
            Some(&row),
            layout,
            &mut fetch_arg,
            reader,
            bytes,
        ),
        "{layout:?} production entry adapter accepts the vector"
    );
    // Wired, the production path acquires exactly the present template
    // arguments: every call here is a probe register/stack read on BPF,
    // so reintroduced, dropped or duplicated fetches fail here on every
    // vector, before any store assert. Full pairs only: a half-present
    // pair acquires nothing (the adapter refuses it before any target
    // read).
    let present_pairs = u32::from(template_args[0] != ARG_NONE && template_args[1] != ARG_NONE)
        + u32::from(template_args[2] != ARG_NONE && template_args[3] != ARG_NONE);
    assert_eq!(
        fetches,
        2 * present_pairs,
        "{layout:?} wired entry acquires exactly its present template arguments"
    );
    // RETURNING arrival state (harness sequencing, as the fill adapter
    // would leave it); the inspected pair lists arrive only via the
    // production entry store above.
    side.phase = 3;
    let mut tail = ObjectCallWire::default();
    let tailed = unsafe { adapter_tail_fill(&mut tail as *mut _, Some(&side), 23, Some(&row)) };
    assert!(tailed, "{layout:?} production tail fills");
    // Root order continues: Find emission, then Get establishment — the
    // same stage chain `run_production_return_arm` executes. Both succeed
    // trivially on request vectors (non-Find, non-Get) with zero reads;
    // they execute so any E4 construction finalizing request state in a
    // later stage is observed, exactly as the root would emit it.
    let (reader, _) = adapter::readers(target);
    let find_emitted = tailed
        && unsafe {
            adapter_emit_find(
                &mut tail as *mut _,
                Some(&side),
                23,
                Some(&row),
                layout,
                adapter::rv_ok(),
                true,
                reader,
            )
        };
    assert!(
        find_emitted,
        "{layout:?} production Find emission accepts the vector"
    );
    let (reader, bytes) = adapter::readers(target);
    let emitted = find_emitted
        && unsafe {
            adapter_emit_get_attributes(
                &mut tail as *mut _,
                Some(&side),
                23,
                Some(&row),
                layout,
                adapter::rv_ok(),
                true,
                reader,
                bytes,
            )
        };
    assert!(
        emitted,
        "{layout:?} production Get emission accepts the vector"
    );
    (side, tail)
}

/// Drive one Get vector through the PRODUCTION Get path: entry retention
/// via the shared `adapter_attributes_entry` the BPF entry adapter
/// calls, then the COMPLETE production emission sequence the return
/// root executes, in root order (tail fill, Find emission, Get
/// establishment). Returns the side row after retention plus the emitted
/// tail. The harness never writes the Get fields or the emitted list
/// itself.
#[allow(clippy::type_complexity)]
fn run_production_get_path(
    target: &std::cell::RefCell<adapter::FakeTarget>,
    layout: p11scope_ebpf_common::LinuxLayout,
    template_base: u64,
    count: u64,
) -> (
    p11scope_ebpf_common::object_wire::ObjectStart,
    p11scope_ebpf_common::object_wire::ObjectCallWire,
) {
    use p11scope_ebpf_common::ARG_NONE;
    use p11scope_ebpf_common::object_flow::{
        adapter_attributes_entry, adapter_emit_find, adapter_emit_get_attributes, adapter_tail_fill,
    };
    use p11scope_ebpf_common::object_wire::{
        OBJECT_ACTION_GET, OBJECT_LAYOUT_ILP32, OBJECT_LAYOUT_LP64, ObjectCallWire,
    };
    let mut row = harness_row(23, OBJECT_ACTION_GET, [ARG_NONE, ARG_NONE]);
    row.template_args = [2, 3, ARG_NONE, ARG_NONE];
    let mut side = p11scope_ebpf_common::object_wire::ObjectStart {
        descriptor_index: 23,
        layout: if layout == p11scope_ebpf_common::LinuxLayout::Lp64 {
            OBJECT_LAYOUT_LP64
        } else {
            OBJECT_LAYOUT_ILP32
        },
        ..Default::default()
    };
    // Argument acquisition is counted at the seam (see the request
    // driver): every call below is a probe register/stack read on BPF.
    let mut fetches = 0u32;
    let mut fetch_arg = |arg: u8| {
        fetches += 1;
        match arg {
            2 => Some(template_base),
            3 => Some(count),
            _ => None,
        }
    };
    let (reader, bytes) = adapter::readers(target);
    assert!(
        adapter_attributes_entry(
            Some(&mut side),
            23,
            Some(&row),
            layout,
            &mut fetch_arg,
            reader,
            bytes,
        ),
        "{layout:?} production Get entry accepts the vector"
    );
    // Wired, the production Get entry acquires exactly its template
    // pointer and count: every call here is a probe register/stack read
    // on BPF, so reintroduced, dropped or duplicated fetches fail here.
    assert_eq!(
        fetches, 2,
        "{layout:?} wired Get entry acquires exactly its template arguments"
    );
    // RETURNING arrival state (harness sequencing); retention arrives
    // only via the production entry store above.
    side.phase = 3;
    let mut tail = ObjectCallWire::default();
    let tailed = unsafe { adapter_tail_fill(&mut tail as *mut _, Some(&side), 23, Some(&row)) };
    assert!(tailed, "{layout:?} production Get tail fills");
    // Root order: Find emission precedes Get establishment (trivially
    // true on Get vectors with zero reads; executes for root fidelity,
    // like the request driver's chain above).
    let (reader, _) = adapter::readers(target);
    let find_emitted = tailed
        && unsafe {
            adapter_emit_find(
                &mut tail as *mut _,
                Some(&side),
                23,
                Some(&row),
                layout,
                adapter::rv_ok(),
                true,
                reader,
            )
        };
    assert!(
        find_emitted,
        "{layout:?} production Find emission accepts the vector"
    );
    let (reader, bytes) = adapter::readers(target);
    assert!(
        unsafe {
            adapter_emit_get_attributes(
                &mut tail as *mut _,
                Some(&side),
                23,
                Some(&row),
                layout,
                adapter::rv_ok(),
                true,
                reader,
                bytes,
            )
        },
        "{layout:?} production Get emission accepts the vector"
    );
    (side, tail)
}

/// Retained Get slots pack densely (the shared protocol only appends),
/// so the retained count is the leading selected-slot prefix.
fn retained_get_prefix_count(side: &p11scope_ebpf_common::object_wire::ObjectStart) -> u8 {
    let mut count = 0;
    while count < 8 && side.slots[count as usize].kind != 0 {
        count += 1;
    }
    count
}
