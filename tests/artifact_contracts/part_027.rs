#[test]
fn lenient_acceptance_corpus_no_regression() {
    let text = read("tests/artifact_contracts.rs");
    let start = text
        .find("// BASE-VENDOR-BEGIN")
        .expect("base vendor begin");
    let end = text.find("// BASE-VENDOR-END").expect("base vendor end");
    assert!(start < end, "base vendor markers out of order");
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in text[start..end].bytes() {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    assert_eq!(
        hash, 0x4ff575259304e92c,
        "vendored base guard changed (hash drifted to {hash:#x}); re-verify against b25542c4d"
    );
    let fixture_bytes = std::fs::read("tests/fixtures/keyops-acceptance-corpus.json")
        .expect("corpus fixture readable");
    let mut fhash: u64 = 0xcbf29ce484222325;
    for byte in fixture_bytes.iter() {
        fhash ^= *byte as u64;
        fhash = fhash.wrapping_mul(0x100000001b3);
    }
    assert_eq!(
        fhash, KEYOPS_CORPUS_FIXTURE_FNV,
        "corpus fixture changed (hash drifted to {fhash:#x}); regen the baked table"
    );
    println!("{:28} {:>16} {:>16} code-ok spans", "probe", "base", "tip");
    let mut failures = Vec::new();
    let mut total_spans = 0usize;
    let mut refused: Vec<&str> = Vec::new();
    for probe in KEYOPS_CORPUS {
        let base_row_id = probe.row.replace('L', "N");
        let base_needle = KEYOPS_FORBIDDEN_BASE
            .iter()
            .find(|r| r.id == base_row_id)
            .unwrap_or_else(|| panic!("corpus {}: no base row {}", probe.name, base_row_id))
            .text;
        let base_result =
            std::panic::catch_unwind(|| base_stream_from_text(probe.snippet, probe.name));
        let base = match base_result {
            Ok(st) => {
                if st.contains(base_needle) {
                    "HIT"
                } else {
                    "MISS"
                }
            }
            Err(payload) => {
                let msg = payload
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
                    .unwrap_or_default();
                if msg.starts_with("REFUSAL") {
                    "REFUSE"
                } else {
                    panic!("corpus {}: base panicked non-refusal: {msg:?}", probe.name);
                }
            }
        };
        let tip_row = KEYOPS_FORBIDDEN_LENIENT
            .iter()
            .find(|r| r.id == probe.row)
            .unwrap_or_else(|| panic!("corpus {}: no tip row {}", probe.name, probe.row));
        let tip_stream = keyops_lenient_process_text(probe.snippet);
        let tip = if keyops_lenient_refusal_scan(probe.snippet).is_some() {
            "REFUSE"
        } else {
            let st = format!(" {} ", tip_stream);
            let needle = format!(" {} ", tip_row.text);
            if st.contains(&needle) { "HIT" } else { "MISS" }
        };
        let stream: Vec<&str> = tip_stream.split_whitespace().collect();
        // C1 occurrence fidelity via code-blanking differential,
        // C2 ordered disjoint contiguity. Either failing means
        // visible code text was deleted, duplicated, scattered
        // or reordered. A typed oracle refusal (malformed or
        // unclosed fence) fails closed instead: it must coincide
        // with a tip refusal, since both run the same shared
        // fence routine on the same snippet.
        match keyops_corpus_code_spans(probe.snippet) {
            Ok(spans) => {
                total_spans += spans.len();
                let blanked = keyops_corpus_blank_code(probe.snippet, &spans);
                let blanked_stream = keyops_lenient_process_text(&blanked);
                let blanked_words: Vec<&str> = blanked_stream.split_whitespace().collect();
                let c1 = keyops_corpus_check_diff(&stream, &blanked_words, &spans);
                let c2 = keyops_corpus_check_ordered(&stream, &spans);
                let code_ok = c1 && c2;
                println!(
                    "{:28} {:>16} {:>16} {:>7} {}",
                    probe.name,
                    base,
                    tip,
                    code_ok,
                    spans.len()
                );
                if !code_ok {
                    let want: Vec<&[String]> = spans.iter().map(|s| s.words.as_slice()).collect();
                    failures.push(format!(
                        "{} [{}]: CODE-CHECK-FAILED c1={c1} c2={c2} spans={want:?}",
                        probe.name, probe.review
                    ));
                }
            }
            Err(refusal) => {
                println!(
                    "{:28} {:>16} {:>16} {:>7} {}",
                    probe.name, base, tip, "refused", 0
                );
                refused.push(probe.name);
                match KEYOPS_CORPUS_ORACLE_REFUSALS
                    .iter()
                    .find(|(name, _, _)| *name == probe.name)
                {
                    Some((_, kind, line)) if *kind == refusal.kind && *line == refusal.line => {}
                    Some((_, kind, line)) => failures.push(format!(
                        "{} [{}]: ORACLE-REFUSAL-MISMATCH got {}:{} want {kind}:{line}",
                        probe.name, probe.review, refusal.kind, refusal.line
                    )),
                    None => failures.push(format!(
                        "{} [{}]: UNEXPECTED-ORACLE-REFUSAL {}:{}",
                        probe.name, probe.review, refusal.kind, refusal.line
                    )),
                }
                if tip != "REFUSE" {
                    failures.push(format!(
                        "{} [{}]: ORACLE-REFUSED-BUT-TIP-PASSED {}:{}",
                        probe.name, probe.review, refusal.kind, refusal.line
                    ));
                }
            }
        }
        if base == "HIT" && tip == "MISS" {
            failures.push(format!(
                "{} [{}]: REGRESSION (base={} tip={})",
                probe.name, probe.review, base, tip
            ));
        }
    }
    assert_eq!(
        total_spans, 61,
        "corpus oracle span count drifted (vacuity guard)"
    );
    let mut refused_sorted = refused.clone();
    refused_sorted.sort_unstable();
    let mut wanted: Vec<&str> = KEYOPS_CORPUS_ORACLE_REFUSALS
        .iter()
        .map(|(name, _, _)| *name)
        .collect();
    wanted.sort_unstable();
    assert_eq!(
        refused_sorted, wanted,
        "refused probe set drifted (a skipped or unexpected oracle refusal)"
    );
    assert!(
        failures.is_empty(),
        "acceptance corpus failures:\n{}",
        failures.join("\n")
    );
}

/// The C1 differential kills single-occurrence code deletion
/// even when the same word survives in prose (the old
/// existential check passed this mutant): the code `pid` is
/// deleted from a stream copy while the prose `pid` stays.
#[test]
fn keyops_corpus_oracle_kills_code_deletion() {
    let snippet =
        "The `<pid>` is used only through the held pidfd bracket no pid number is published.";
    let spans = keyops_corpus_code_spans(snippet).expect("benign snippet spans");
    assert_eq!(spans.len(), 1, "one code span");
    assert_eq!(spans[0].words, vec!["pid".to_string()]);
    let full = keyops_lenient_process_text(snippet);
    let full_words: Vec<&str> = full.split_whitespace().collect();
    let blanked = keyops_corpus_blank_code(snippet, &spans);
    let blanked_stream = keyops_lenient_process_text(&blanked);
    let blanked_words: Vec<&str> = blanked_stream.split_whitespace().collect();
    assert!(
        keyops_corpus_check_diff(&full_words, &blanked_words, &spans),
        "healthy C1 must pass"
    );
    assert!(
        keyops_corpus_check_ordered(&full_words, &spans),
        "healthy C2 must pass"
    );
    // Mutant: delete the FIRST pid (the code occurrence).
    let mut mutated: Vec<&str> = Vec::new();
    let mut dropped = false;
    for w in &full_words {
        if !dropped && *w == "pid" {
            dropped = true;
            continue;
        }
        mutated.push(w);
    }
    assert!(dropped, "mutant removed a pid");
    assert!(
        !keyops_corpus_check_diff(&mutated, &blanked_words, &spans),
        "C1 must fail when the code occurrence is deleted"
    );
    // C2 alone is blind here (the prose pid still matches) --
    // this documents why C1 exists.
    assert!(keyops_corpus_check_ordered(&mutated, &spans));
}

/// C1 kills the deletion of one of two identical spans.
#[test]
fn keyops_corpus_oracle_kills_duplicate_span_deletion() {
    let snippet = "`callers` and `callers` kept";
    let spans = keyops_corpus_code_spans(snippet).expect("benign snippet spans");
    assert_eq!(spans.len(), 2);
    let full = keyops_lenient_process_text(snippet);
    let full_words: Vec<&str> = full.split_whitespace().collect();
    let blanked = keyops_corpus_blank_code(snippet, &spans);
    let blanked_stream = keyops_lenient_process_text(&blanked);
    let blanked_words: Vec<&str> = blanked_stream.split_whitespace().collect();
    assert!(keyops_corpus_check_diff(
        &full_words,
        &blanked_words,
        &spans
    ));
    let mut mutated: Vec<&str> = Vec::new();
    let mut dropped = false;
    for w in &full_words {
        if !dropped && *w == "callers" {
            dropped = true;
            continue;
        }
        mutated.push(w);
    }
    assert!(
        !keyops_corpus_check_diff(&mutated, &blanked_words, &spans),
        "C1 must fail when one duplicate span occurrence is deleted"
    );
}

/// C2 kills cross-span reordering that the multiset check
/// cannot see.
#[test]
fn keyops_corpus_oracle_kills_reorder() {
    let snippet = "`alpha` then `beta`";
    let spans = keyops_corpus_code_spans(snippet).expect("benign snippet spans");
    assert_eq!(spans.len(), 2);
    let full = keyops_lenient_process_text(snippet);
    let full_words: Vec<&str> = full.split_whitespace().collect();
    assert_eq!(full_words, vec!["alpha", "then", "beta"]);
    let reordered = vec!["beta", "then", "alpha"];
    let blanked = keyops_corpus_blank_code(snippet, &spans);
    let blanked_stream = keyops_lenient_process_text(&blanked);
    let blanked_words: Vec<&str> = blanked_stream.split_whitespace().collect();
    assert!(keyops_corpus_check_diff(&reordered, &blanked_words, &spans));
    assert!(
        !keyops_corpus_check_ordered(&reordered, &spans),
        "C2 must fail when spans are reordered"
    );
    assert!(keyops_corpus_check_ordered(&full_words, &spans));
}

/// C1 kills total code suppression (blanked stream presented
/// as the full stream).
#[test]
fn keyops_corpus_oracle_kills_total_suppression() {
    let snippet = "The `<pid>` is used.";
    let spans = keyops_corpus_code_spans(snippet).expect("benign snippet spans");
    assert_eq!(spans.len(), 1);
    let blanked = keyops_corpus_blank_code(snippet, &spans);
    let blanked_stream = keyops_lenient_process_text(&blanked);
    let blanked_words: Vec<&str> = blanked_stream.split_whitespace().collect();
    assert!(
        !keyops_corpus_check_diff(&blanked_words, &blanked_words, &spans),
        "C1 must fail when all code words are suppressed"
    );
}

/// Same-length backtick runs: the inner single backtick is
/// literal span content, not a delimiter.
#[test]
fn keyops_corpus_oracle_same_length_runs() {
    let spans = keyops_corpus_code_spans("``a`b``\n").expect("benign snippet spans");
    assert_eq!(spans.len(), 1, "one span, not two");
    assert_eq!(spans[0].words, vec!["a".to_string(), "b".to_string()]);
    let stream = keyops_lenient_process_text("``a`b``\n");
    assert_eq!(stream, "a b");
}

/// Mechanical sharing proof: both streams AND the corpus
/// oracle classify every line through the ONE shared
/// KeyopsFenceTracker routine (keyops_fence_step), so none can
/// apply divergent fence validation. The test reads the three
/// caller bodies (brace-matched) and requires (a) exactly one
/// `fn keyops_fence_step` definition, (b) a call inside
/// keyops_lex_lenient_file (the lenient line classifier) plus
/// delegation from keyops_lenient_process_text, (c) a call
/// inside keyops_stream_selected_lines (the shared strict loop
/// every file-stream entry delegates to), (d) a call inside
/// keyops_corpus_code_spans, (e) no remaining private fence
/// toggle in any of the three callers, (f) the shared call is
/// the FIRST fence decision in each caller (no
/// continue/return between the trim binding and the call, so a
/// selective pre-call bypass cannot hide), (g) no direct
/// canonical-predicate calls in any caller body (all fence
/// validation goes through the routine), and (h) every
/// strict-family entry delegates to the shared loop with no
/// private toggles or direct helper calls of its own.
#[test]
fn keyops_both_streams_share_fence_routine() {
    let src = read("tests/artifact_contracts.rs");
    let scrape = |name: &str| -> String {
        let anchor = format!("\nfn {name}(");
        let start = src
            .find(&anchor)
            .unwrap_or_else(|| panic!("{name} body not found"));
        let tail = &src[start..];
        let open = tail.find('{').expect("fn has a body");
        let mut depth = 0usize;
        let mut end = None;
        for (i, c) in tail.char_indices().skip(open) {
            if c == '{' {
                depth += 1;
            } else if c == '}' {
                depth -= 1;
                if depth == 0 {
                    end = Some(i + 1);
                    break;
                }
            }
        }
        tail[..end.unwrap_or_else(|| panic!("{name} body end not found"))].to_string()
    };
    // Line-start anchored: this test's own needle literal must not
    // self-match.
    let defs = src.matches("\nfn keyops_fence_step(").count();
    assert_eq!(
        defs, 1,
        "exactly one shared fence routine must exist, found {defs}"
    );
    for stream in [
        "keyops_lex_lenient_file",
        "keyops_stream_selected_lines",
        "keyops_corpus_code_spans",
    ] {
        let body = scrape(stream);
        assert!(
            body.contains("keyops_fence_step("),
            "{stream} must call the shared keyops_fence_step routine"
        );
        assert!(
            !body.contains("fence_open = !"),
            "{stream} must not keep a private fence toggle"
        );
        assert!(
            !body.contains("in_code = !"),
            "{stream} must not keep a private code toggle"
        );
        // First-fence-decision: nothing may divert control
        // between the line's trim binding and the shared call.
        let call = body
            .find("keyops_fence_step(")
            .expect("shared call present");
        let bind = body[..call]
            .rfind("trim_start()")
            .unwrap_or_else(|| panic!("{stream} has no trim binding before the shared call"));
        let gap = &body[bind..call];
        assert!(
            !gap.contains("continue"),
            "{stream} must not continue before the shared fence call"
        );
        assert!(
            !gap.contains("return"),
            "{stream} must not return before the shared fence call"
        );
        for helper in [
            "keyops_is_canonical_opener(",
            "keyops_is_canonical_closer(",
            "keyops_fence_run_len(",
        ] {
            assert!(
                !body.contains(helper),
                "{stream} must not call {helper} directly (use the shared routine)"
            );
        }
    }
    assert!(
        scrape("keyops_lenient_process_text").contains("keyops_lex_lenient_file("),
        "the lenient stream entry must delegate to the sharing classifier"
    );
    for entry in [
        "keyops_file_stream",
        "keyops_file_stream_nonstrict",
        "keyops_file_stream_kl_current",
    ] {
        let body = scrape(entry);
        assert!(
            body.contains("keyops_stream_selected_lines("),
            "{entry} must delegate to the shared strict loop"
        );
        assert!(
            !body.contains("fence_open = !"),
            "{entry} must not keep a private fence toggle"
        );
        assert!(
            !body.contains("in_code = !"),
            "{entry} must not keep a private code toggle"
        );
        for helper in [
            "keyops_is_canonical_opener(",
            "keyops_is_canonical_closer(",
            "keyops_fence_run_len(",
        ] {
            assert!(
                !body.contains(helper),
                "{entry} must not call {helper} directly (use the shared routine)"
            );
        }
    }
}

/// Byte-exact never-drop self-check: the lexer's concatenated
/// segments equal the input minus clean-block lines ONLY, byte
/// for byte, over every corpus probe and every release-surface
/// file. Block lines are the one recognized invisible form;
/// everything else -- refdefs, dests, tags, labels, markup,
/// blanks, backticks, fence lines -- reaches the checker. The
/// expected text is computed independently (own drop
/// accounting; fence tracking reuses the guard canonical
/// predicates, span STATE ONLY comes from the shared splitter,
/// and block validity reuses the oracle's predicate, each
/// pinned and probed separately). Any reintroduced drop breaks
/// the equality loudly.
#[test]
fn lenient_lexer_keeps_everything_but_blocks() {
    fn expected_kept(text: &str) -> String {
        let lines: Vec<&str> = text.split('\n').collect();
        let ends_nl = text.ends_with('\n');
        let mut fence: Option<(char, usize)> = None;
        let mut olen: Option<usize> = None;
        let mut out = String::new();
        let mut idx = 0;
        while idx < lines.len() {
            let raw = lines[idx];
            let nl = if idx + 1 < lines.len() || ends_nl {
                "\n"
            } else {
                ""
            };
            let t = raw.trim_start();
            if t.starts_with("```") || t.starts_with("~~~") {
                if let Some((ch, n)) = fence {
                    if keyops_is_canonical_closer(t, ch, n) {
                        fence = None;
                    }
                } else if keyops_is_canonical_opener(t) {
                    let ch = t.chars().next().unwrap_or('`');
                    fence = Some((ch, keyops_fence_run_len(t, ch)));
                }
                olen = None;
                out.push_str(raw);
                out.push_str(nl);
                idx += 1;
                continue;
            }
            if fence.is_some() {
                out.push_str(raw);
                out.push_str(nl);
                idx += 1;
                continue;
            }
            if olen.is_none()
                && let Some(close) = keyops_corpus_find_block_close(&lines, idx)
            {
                idx = close + 1;
                continue;
            }
            out.push_str(raw);
            out.push_str(nl);
            if raw.trim().is_empty() {
                olen = None;
            } else {
                (_, olen) = keyops_split_code_spans_stateful(raw, olen);
            }
            idx += 1;
        }
        out
    }
    fn check(text: &str, label: &str) {
        let (_, segments, _) = keyops_lex_lenient_file(text);
        let got: String = segments.iter().map(|s| s.text.as_str()).collect();
        assert_eq!(
            got,
            expected_kept(text),
            "lexer dropped or added bytes on {label}"
        );
    }
    for probe in KEYOPS_CORPUS {
        check(probe.snippet, probe.name);
    }
    for path in keyops_surface_files() {
        let rel = path.to_str().expect("UTF-8 documentation path");
        check(&read(rel), rel);
    }
}

/// Healthy multi-line span passes both checks end to end.
#[test]
fn keyops_corpus_oracle_passes_healthy_multicode() {
    let snippet = "`Folded edges keep\nthe class\nthe fold.`";
    let spans = keyops_corpus_code_spans(snippet).expect("benign snippet spans");
    assert_eq!(spans.len(), 1);
    let full = keyops_lenient_process_text(snippet);
    let full_words: Vec<&str> = full.split_whitespace().collect();
    let blanked = keyops_corpus_blank_code(snippet, &spans);
    let blanked_stream = keyops_lenient_process_text(&blanked);
    let blanked_words: Vec<&str> = blanked_stream.split_whitespace().collect();
    assert!(keyops_corpus_check_diff(
        &full_words,
        &blanked_words,
        &spans
    ));
    assert!(keyops_corpus_check_ordered(&full_words, &spans));
}

/// The oracle fails closed on malformed fences through the
/// shared routine (third caller): a word-carrying malformed
/// line refuses typed with its snippet line instead of
/// yielding a span (the whole-line-span approach cannot pin
/// word-empty shapes, so spanning was replaced by refusal).
#[test]
fn keyops_corpus_oracle_refuses_malformed_fence_line() {
    let snippet = "~~~\nsome visible code\n~~~ alpha beta\nafterwards\n";
    match keyops_corpus_code_spans(snippet) {
        Ok(spans) => panic!(
            "oracle must refuse the malformed fence line, got {} spans",
            spans.len()
        ),
        Err(refusal) => {
            assert_eq!(refusal.kind, "NONCANONICAL_FENCE");
            assert_eq!(refusal.line, 3);
        }
    }
}

/// Word-empty malformed fence lines refuse typed (both chars
/// plus the empty-info shape): their visible bytes fold to
/// zero words, so no span could pin them -- refusal is the
/// only honest oracle verdict. Deleting such a line from a
/// stream copy must therefore never read code-ok=true.
#[test]
fn keyops_corpus_oracle_refuses_word_empty_malformed_fence() {
    // (snippet, kind, line): pure-tilde mismatched close,
    // pure-backtick shorter close, closer with an empty
    // (punctuation-only) info word.
    for (snippet, kind, line) in [
        ("```\ncode\n~~~\nafter\n", "NONCANONICAL_FENCE", 3),
        ("````\ncode\n```\nafter\n", "NONCANONICAL_FENCE", 3),
        ("```\ncode\n``` `\nafter\n", "NONCANONICAL_FENCE", 3),
    ] {
        match keyops_corpus_code_spans(snippet) {
            Ok(spans) => panic!("oracle must refuse {snippet:?}, got {} spans", spans.len()),
            Err(refusal) => {
                assert_eq!(refusal.kind, kind, "kind for {snippet:?}");
                assert_eq!(refusal.line, line, "line for {snippet:?}");
            }
        }
    }
}

/// Malformed OPENERS refuse typed at line 1 through the
/// shared routine (both chars): a selective bypass that skips
/// the shared call exactly for openers must fail here (and in
/// the corpus test's per-probe expects). The backtick shape is
/// the collected badopener-info-n08 snippet verbatim.
#[test]
fn keyops_corpus_oracle_refuses_malformed_opener() {
    for snippet in [
        "```rust tail\nFolded edges keep the class the fold classified from their frozen exited state, so both totals stay exact across the fold.\ntail\n",
        "~~~rust tail\ncode\n~~~\n",
    ] {
        match keyops_corpus_code_spans(snippet) {
            Ok(spans) => panic!(
                "oracle must refuse the malformed opener {snippet:?}, got {} spans",
                spans.len()
            ),
            Err(refusal) => {
                assert_eq!(refusal.kind, "NONCANONICAL_FENCE", "kind for {snippet:?}");
                assert_eq!(refusal.line, 1, "line for {snippet:?}");
            }
        }
    }
}

/// The oracle attributes an unclosed fence to its opener line,
/// exactly like the strict stream (same shared finish).
#[test]
fn keyops_corpus_oracle_refuses_unclosed_fence_at_opener() {
    let snippet = "```\nsome visible code\n";
    match keyops_corpus_code_spans(snippet) {
        Ok(spans) => panic!(
            "oracle must refuse the unclosed fence, got {} spans",
            spans.len()
        ),
        Err(refusal) => {
            assert_eq!(refusal.kind, "UNTERMINATED_FENCE");
            assert_eq!(refusal.line, 1);
        }
    }
}

/// The per-operation scan cap the current docs quote is the one the code
/// applies. Hashing draws only on the window allowance (no per-operation
/// leg), so current docs name a per-scan cap, never per-scan/hash.
/// Released CHANGELOG entries keep their historical wording and stay out
/// of this contract.
#[test]
fn documented_scan_operation_cap_matches_the_code() {
    let scan = split_sources::item_inner("src/discovery/scan.rs", "ScanLimits::default");
    let expression = scan
        .lines()
        .find_map(|line| line.trim().strip_prefix("per_object_bytes: "))
        .expect("ScanLimits::default sets per_object_bytes")
        .trim_end_matches(',');
    let bytes: u64 = expression
        .split('*')
        .map(|factor| factor.trim().parse::<u64>().expect("a numeric factor"))
        .product();
    assert_eq!(bytes % (1024 * 1024), 0, "{expression}");
    let quoted = format!("{} MiB per scan operation", bytes / (1024 * 1024));
    for path in ["docs/overview.md", "docs/usage.md"] {
        let flat = read(path).split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            !flat.contains("per scan/hash operation"),
            "{path} must not state a per-hash operation cap"
        );
        assert!(flat.contains(&quoted), "{path} must state {quoted:?}");
        let stated = flat.matches("MiB per scan operation").count();
        assert_eq!(
            stated,
            flat.matches(&quoted).count(),
            "{path} states another per-operation cap"
        );
    }
}

#[test]
fn daemonset_posture_is_hardened_and_documented() {
    // MED (DaemonSet privilege posture): node-root-capable by design, so
    // the manifest ships the cheap hardening (read-only root + a size-capped
    // scratch emptyDir) and documents the least-privilege variant + seccomp backlog.
    let daemonset = read("deploy/k8s/20-daemonset.yaml");
    for marker in [
        "readOnlyRootFilesystem: true",
        "emptyDir:",
        "sizeLimit:",
        "mountPath: /tmp",
        "mountPath: /var/tmp",
        "Least-privilege variant",
        "allowPrivilegeEscalation: false",
        "type: RuntimeDefault",
        "- ALL",
    ] {
        assert!(
            daemonset.contains(marker),
            "deploy/k8s/20-daemonset.yaml is missing: {marker}"
        );
    }
    assert!(
        !daemonset.contains("privileged: true"),
        "the observer must not run privileged"
    );
    let readme = read("deploy/k8s/README.md").to_lowercase();
    assert!(
        readme.contains("read-only root") && readme.contains("least-privilege variant"),
        "deploy/k8s/README.md must document the read-only-root + least-privilege-variant posture"
    );
}

#[test]
fn k8s_entry_hardens_the_scratch_mount() {
    // K1 regression: kubelet creates the scratch emptyDir 0777 without the
    // sticky bit, which the observer's output trust check refuses. The entry
    // script must restore classic /tmp mode before exec, paired with the
    // manifest's scratch mount at the same path.
    let entry = read("scripts/k8s-profile-entry.sh");
    assert!(
        entry.contains("chmod 1777 /tmp /var/tmp"),
        "k8s-profile-entry.sh must harden /tmp and /var/tmp before exec"
    );
    let daemonset = read("deploy/k8s/20-daemonset.yaml");
    assert!(
        daemonset.contains("mountPath: /tmp"),
        "the hardened path must stay the manifest's scratch mount"
    );
    // K3 regression: a direct `kubectl exec ... p11scope inventory --system
    // -o /tmp/...` (the documented inventory command) runs without the entry
    // script, so the pod itself must harden the mount at start.
    assert!(
        daemonset.contains(
            r#"command: ["/bin/sh", "-c", "chmod 1777 /tmp /var/tmp && exec sleep infinity"]"#
        ),
        "the observer container must harden /tmp and /var/tmp at pod start"
    );
}

#[test]
fn gate_scripts_pin_the_toolchain() {
    for path in [
        "scripts/verify-canaries.sh",
        "scripts/verify-induced-gaps.sh",
        "scripts/verify-inspect-doctor.sh",
        "scripts/matrix/verify-fork-scope.sh",
        "scripts/matrix/verify-proxy-stack.sh",
    ] {
        run_ok("sh", &["-n", path]);
        for line in read(path).lines().map(str::trim_start) {
            if !line.starts_with('#')
                && (line.starts_with("cargo ") || line.contains(" cargo build"))
            {
                assert!(
                    line.contains("$(cat .release-rust-version)"),
                    "unpinned cargo command in {path}: {line}"
                );
            }
        }
    }
}

#[test]
fn production_bpf_toolchain_is_frozen() {
    let toolchain = read("crates/ebpf/rust-toolchain.toml");
    let build = read("build.rs");
    let tools = read("build_support/bpf_tools.rs");
    let ci = read(".github/workflows/ci.yml");

    assert!(toolchain.contains("channel = \"nightly-2026-05-20\""));
    assert!(build.contains("#[path = \"build_support/bpf_tools.rs\"]\nmod bpf_tools;"));
    assert!(build.contains("bpf_tools::bpf_cargo_command_from_env()"));
    assert!(tools.contains("\"+nightly-2026-05-20\""));
    assert!(!tools.contains("\"+nightly\""));
    assert!(ci.contains("toolchain install nightly-2026-05-20 "));
    assert!(!ci.contains("toolchain install nightly "));
}

/// The lines of the YAML block introduced by `header`, up to the next line at the
/// same or shallower indent. Blank lines and comments belong to the block.
///
/// Three guards used to bound the checks job as "everything before
/// `\n  archive-log:\n`", which is not the same thing: inserting a job between the
/// two put it inside, and renaming `archive-log` fell back to the whole file, in
/// both cases silently widening a claim that is about one job. Panicking on a
/// missing header is the point — a silent fallback is what made that invisible.
fn block_under<'a>(source: &'a str, header: &str) -> &'a str {
    let indent = header.len() - header.trim_start().len();
    let opened = format!("\n{header}\n");
    let start = source
        .find(&opened)
        .unwrap_or_else(|| panic!("ci.yml has no {:?} block", header.trim()))
        + opened.len();
    let body = &source[start..];
    let end = body
        .match_indices('\n')
        .map(|(at, _)| at + 1)
        .find(|at| {
            let line = body[*at..].split('\n').next().unwrap_or_default();
            let trimmed = line.trim_start();
            !trimmed.is_empty() && !trimmed.starts_with('#') && line.len() - trimmed.len() <= indent
        })
        .unwrap_or(body.len());
    &body[..end]
}

/// The hosted check jobs that together replaced the single `checks-and-e2e`
/// job. They run on every push and pull request; the BPF comparison follows
/// tests. Every one gates the run: `archive-log` keeps each one's log and `quarantine`
/// fires when any one fails.
const CHECK_JOBS: [&str; 6] = [
    "lint",
    "audit",
    "tests",
    "bpf-noninterference",
    "contracts",
    "scripts",
];

/// Every job that runs project Cargo after reconstructing the pinned
/// dependency sources: the check jobs plus the coverage shards and report.
const CARGO_JOBS: [&str; 8] = [
    "lint",
    "audit",
    "tests",
    "bpf-noninterference",
    "contracts",
    "scripts",
    "coverage",
    "coverage-report-gate",
];

#[test]
fn hosted_pipeline_requires_exact_default_bpf_comparison() {
    let ci = read(".github/workflows/ci.yml");
    let driver = read("scripts/check-bpf-noninterference.py");
    assert_hosted_bpf_noninterference(&ci).unwrap();
    assert_bpf_snapshot_dependency_preparation(&driver).unwrap();
    assert_hosted_bpf_external_lane_calls(&ci).unwrap();
    let comparison = job_block(&ci, "bpf-noninterference");
    let call = r#"python3 -I scripts/check-bpf-noninterference.py \"#;
    for changed in [
        comparison.replacen(
            "set -euo pipefail",
            "set -euo pipefail\n          scripts/verify-inspect-doctor.sh",
            1,
        ),
        comparison.replacen(call, &format!("sudo {call}"), 1),
        comparison.replacen(
            call,
            &format!("{call} && scripts/verify-inspect-doctor.sh"),
            1,
        ),
    ] {
        let changed = ci.replacen(comparison, &changed, 1);
        assert!(
            assert_hosted_bpf_external_lane_calls(&changed).is_err(),
            "an additional or altered external comparison lane must be rejected"
        );
    }
    for marker in [
        "needs: [dedupe, tests]",
        "!cancelled() && needs.dedupe.outputs.run == 'true'",
        "fetch-depth: 0",
        // Pinned baseline v0.6.0 tag: the v0.6.0 release objects, plus
        // the reviewed PQC parameter-set allowed transition for the
        // v0.7.0 line; all enumerated in the ci.yml comment.
        "BASELINE_TAG=v0.6.0",
        "--allowed-change-record \"$GITHUB_WORKSPACE/scripts/bpf-noninterference-allowed.json\"",
        "--repeat-baseline",
        "--candidate \"$GITHUB_SHA\"",
        "--work \"$comparison_root/integration\"\n",
        "test -s \"$comparison_root/integration/comparison.json\"",
        "${{ runner.temp }}/bpf-noninterference/*/candidate/",
    ] {
        let block = job_block(&ci, "bpf-noninterference");
        let changed = ci.replacen(block, &block.replacen(marker, "", 1), 1);
        assert!(
            assert_hosted_bpf_noninterference(&changed).is_err(),
            "removing {marker:?} must reject the comparison job"
        );
    }
    let revived = ci.replacen(
        "--work \"$comparison_root/integration\"\n",
        "--work \"$comparison_root/integration\" --host-compiler-transition\n",
        1,
    );
    assert!(
        assert_hosted_bpf_noninterference(&revived).is_err(),
        "reviving the removed host compiler transition must reject the comparison job"
    );
    let prepare = r#"command(["python3", "-I", "scripts/prepare-dependencies.py"]"#;
    let fetch = r#""fetch", "--locked", "--manifest-path", str(logical / "Cargo.toml")"#;
    for marker in [
        prepare,
        fetch,
        r#""fetch", "--locked", "--manifest-path", str(logical / "crates/ebpf/Cargo.toml")"#,
        r#""fetch", "--locked", "--manifest-path", nightly["manifest"]"#,
        r#"env["CARGO_NET_OFFLINE"] = "true""#,
        r#"host_env["CARGO_NET_OFFLINE"] = "true""#,
        r#"build_log = command([host_cargo, "build", "--locked", "--offline", "--lib""#,
        "with logical_source_alias(source, logical) as verify:",
        "\n        verify()\n        result = run_command(*args, **kwargs)",
        "result = run_command(*args, **kwargs)\n        verify()\n",
        r#""--no-deps", "--format-version", "1", "--manifest-path", str(logical / "Cargo.toml")]"#,
        r#""--no-default-features", "--message-format=json", "--manifest-path", str(logical / "Cargo.toml")]"#,
    ] {
        assert!(
            assert_bpf_snapshot_dependency_preparation(&driver.replacen(marker, "", 1)).is_err(),
            "removing {marker:?} must reject snapshot preparation"
        );
    }
    let moved = driver
        .replacen(prepare, "", 1)
        .replacen(fetch, &format!("{fetch}\n{prepare}"), 1);
    assert!(assert_bpf_snapshot_dependency_preparation(&moved).is_err());
    for manifest in [
        r#"str(logical / "Cargo.toml")"#,
        r#"str(logical / "crates/ebpf/Cargo.toml")"#,
    ] {
        let poisoned = driver.replacen(manifest, r#""/unreviewed/Cargo.toml""#, 1);
        assert!(assert_bpf_snapshot_dependency_preparation(&poisoned).is_err());
    }
}

/// The `scripts` check job: it prints the UNRUN block and runs every
/// validator `--self-test` and every lane this pipeline runs in full, so the
/// UNRUN labels' "in this job" means this block. Bounded by its own header
/// rather than by whatever happens to follow it.
fn checks_job(ci: &str) -> &str {
    block_under(ci, "  scripts:")
}
