
/// Control (Devin fix15 NB2): the sweep-side struct payload
/// downcasts to its typed fields (the conversion the harness
/// relies on when `KEYOPS_OUTCOME_PATH` is set). No env involved.
#[test]
fn keyops_failure_struct_downcasts() {
    let result = std::panic::catch_unwind(|| {
        std::panic::panic_any(KeyopsFailure {
            row: Some("L08".to_string()),
            kind: Some("forbidden".to_string()),
            message: "row=L08 (probe)".to_string(),
        })
    });
    let payload = result.unwrap_err();
    let failure = payload
        .downcast_ref::<KeyopsFailure>()
        .expect("struct payload");
    assert_eq!(failure.row.as_deref(), Some("L08"));
    assert_eq!(failure.kind.as_deref(), Some("forbidden"));
    assert_eq!(failure.message, "row=L08 (probe)");
}

/// Pins for the frozen-outcome grammar (strict strings only reach
/// the harness as text): full-payload match on the three shapes,
/// plus near-miss rejections.
#[test]
fn keyops_parse_frozen_outcome_pins() {
    for (msg, row, kind) in [
        (
            "row=N08 (forbidden claim matched in normalized stream of docs/releases/v0.7.2.md); evidence: x",
            Some("N08"),
            Some("forbidden"),
        ),
        (
            "row=F05 (forbidden 0.8.0 claim matched in normalized stream of docs/releases/v0.8.0.md); evidence: x",
            Some("F05"),
            Some("forbidden"),
        ),
        (
            "row=F12 (forbidden 0.8.0 claim matched in folded stream of README.md); evidence: x",
            Some("F12"),
            Some("forbidden"),
        ),
        (
            "row=F (forbidden 0.8.0 claim matched in folded stream of README.md); evidence: x",
            None,
            None,
        ),
        (
            "row=G01 (forbidden 0.8.0 claim matched in folded stream of README.md); evidence: x",
            None,
            None,
        ),
        (
            "REFUSAL kind=DECODE file=docs/known-limitations.md",
            None,
            Some("refusal-decode"),
        ),
        (
            "REFUSAL kind=HTML_TAG file=a line=3 char=U+003C",
            None,
            Some("refusal-html_tag"),
        ),
        (
            "REFUSAL kind=NONCANONICAL_FENCE file=a line=3",
            Some("a:3"),
            Some("refusal-noncanonical_fence"),
        ),
        (
            "REFUSAL kind=UNTERMINATED_FENCE file=a line=7",
            Some("a:7"),
            Some("refusal-unterminated_fence"),
        ),
        (
            "REFUSAL kind=UNTERMINATED_FENCE file=a",
            None,
            Some("refusal-unterminated_fence"),
        ),
        (
            "release span missing: docs/known-limitations.md ## Foo",
            None,
            Some("span_missing"),
        ),
        (
            "release span missing: docs/known-limitations.md ## Known limitations in 0.7",
            None,
            Some("span_missing"),
        ),
        (
            "row=N08 (forbidden claim matched in normalized stream of docs/releases/v0.7.2.md); evidence: ",
            None,
            None,
        ),
        (
            "row=X08 (forbidden claim matched in normalized stream of f); evidence: x",
            None,
            None,
        ),
        ("REFUSAL kind=decode file=a", None, None),
        ("release span missing: f Heading", None, None),
        ("", None, None),
    ] {
        let got = keyops_parse_frozen_outcome(msg);
        match (row, kind) {
            (None, None) => assert_eq!(got, None, "grammar accepts {msg:?}"),
            _ => {
                let (r, k) = got.unwrap_or_else(|| panic!("grammar rejects {msg:?}"));
                assert_eq!(r.as_deref(), row, "grammar row {msg:?}");
                assert_eq!(k.as_deref(), kind, "grammar kind {msg:?}");
            }
        }
    }
}

/// Sync pin (GLM fix15 NB7): the lenient refdef detector is a copy
/// of the strict one (the strict name is banned inside the
/// normalizer region); both must agree on this corpus.
#[test]
fn keyops_refdef_detectors_agree() {
    for line in [
        "[x]: u", "[^1]: hi", "[x] no", "[]: x", "[a[b]: y", "x", "[x]:", " [x]: u", "[x] : u", "",
        "[é]: u",
    ] {
        assert_eq!(
            keyops_is_ref_def_line(line),
            keyops_is_refdef_line(line),
            "refdef agree {line:?}"
        );
    }
}
// CHECKERS-END

// BASE-VENDOR-BEGIN (frozen vendor of b25542c4d "test: match
// forbidden claims on one normalized stream, refuse the rest":
// the pre-lane whole-surface guard. DO NOT EDIT: any change
// breaks the FNV pin in lenient_acceptance_corpus_no_regression.
// reduce_links/collapse/ordered_rest are byte-identical to tip
// (verified at vendoring) and reused, not copied.
fn base_has_structural_opener(t: &str) -> bool {
    t.starts_with("```")
        || t.starts_with("- ")
        || t.starts_with("* ")
        || t.starts_with("+ ")
        || keyops_ordered_rest(t)
        || t.starts_with('>')
        || t.starts_with('#')
}

fn base_canon_line(line: &str, lineno: usize, rel: &str) -> String {
    let mut s = line.trim().to_string();
    for _ in 0..8 {
        let t = s.trim_start().to_string();
        if t.starts_with("```") {
            return String::new();
        }
        if t.starts_with("- ") || t.starts_with("* ") || t.starts_with("+ ") {
            s = t[2..].to_string();
            continue;
        }
        let digits = t.chars().take_while(|c| c.is_ascii_digit()).count();
        if digits > 0 {
            let rest = &t[digits..];
            if let Some(after) = rest.strip_prefix(". ").or_else(|| rest.strip_prefix(") ")) {
                s = after.to_string();
                continue;
            }
        }
        if let Some(after) = t.strip_prefix('>') {
            s = after.to_string();
            continue;
        }
        if t.starts_with('#') {
            let u = t.trim_start_matches('#');
            s = u.strip_prefix(' ').unwrap_or(u).to_string();
            continue;
        }
        break;
    }
    if base_has_structural_opener(s.trim_start()) {
        panic!("REFUSAL kind=NESTING_OVER_CAP file={rel} line={lineno}");
    }
    s.trim().to_string()
}

fn base_normalize_text(s: &str) -> String {
    let linked = keyops_reduce_links(s);
    let demarked = linked
        .replace('`', "")
        .replace("**", "")
        .replace("__", "")
        .replace('|', " ");
    keyops_collapse(&demarked.to_lowercase())
}

fn base_stream_from_text(text: &str, rel: &str) -> String {
    // b25542c4d keyops_file_stream minus file IO (decode
    // refusal cannot fire on &str): fence toggle on
    // trim-start ``` only, canon per line, unterminated
    // fence refuses, join, normalize.
    let mut parts = Vec::new();
    let mut fence_open = false;
    for (idx, line) in text.lines().enumerate() {
        if line.trim_start().starts_with("```") {
            fence_open = !fence_open;
            continue;
        }
        let canon = base_canon_line(line, idx + 1, rel);
        if !canon.is_empty() {
            parts.push(canon);
        }
    }
    if fence_open {
        panic!("REFUSAL kind=UNTERMINATED_FENCE file={rel}");
    }
    base_normalize_text(&parts.join(" "))
}

const KEYOPS_FORBIDDEN_BASE: &[KeyopsForbiddenRow] = &[
    KeyopsForbiddenRow {
        id: "N00",
        text: "status: proposed row; records the owner ruling of 2026-10-03. it adds no capture: every field comes from /proc reads the inventory scan lane already makes, and it changes no v1/v2 exclusion (trace, profile and inspect outputs are untouched).",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N01",
        text: "caller, incarnation and pair state stays bounded: a proven-exited caller row is retired only after a published presentation rendered it, into the exact budgets.callers.retired aggregate; rows that carried attributed calls fold their edges and instances into the exact per-module modules[].departed_use aggregate first (every count summed, every function/rv breakdown unioned, every folded caller named up to the shared identity bounds), counted in budgets.callers.retired_with_calls, so churn alone never fills the 4096-caller budget.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N02",
        text: "the stop-time scan gap now says processes missed by the latest scan rather than processes missed by every scan; the detail explains that the processes were live at stop but absent from the latest completed pass.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N03",
        text: "a caller whose process is proven exited or exec-retired keeps its row until a published presentation has rendered it; the coordinator then folds the row into the exact budgets.callers.retired aggregate (additive within v1) and removes it; rows that carried attributed calls fold their edges and instances into the per-module departed_use aggregate first (v0.7.2; counted in budgets.callers.retired_with_calls), so a busy host never fills the caller budget with churn.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N04",
        text: "a run member other than the command you named is briefly stopped the first time it maps an executable file the capture has not seen, under every pause policy; the observer proves the file, attaches a provider's probes, and resumes it before that file's code runs, so even a descendant that cold-loads the provider is caught.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N05",
        text: "exited callers > fold into exact aggregates, reports survive more output failures, and > several key-operation loss paths are named more precisely.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N06",
        text: "exited callers fold into exact aggregates, reports survive more output failures, and several key-operation loss paths are named more precisely.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N07",
        text: "fixed in 0.7.2: run, inventory --cgroup and inventory --system captures no longer drop attached providers when processes turn over, so calls no longer go missing without a gap row.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N08",
        text: "folded edges keep the class the fold classified from their frozen exited state, so both totals stay exact across the fold.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N09",
        text: "hkdf (ckk_hkdf, value lengths 12/48) and edwards/montgomery (ec_edwards/ec_montgomery with ed25519/ed448/x25519/x448) keys label without a query; versions 1–5 stay frozen and byte-stable.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N10",
        text: "observer memory still grows slowly with process churn, even though exited callers fold into exact per-module aggregates.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N11",
        text: "shipped in 0.7.2 and no longer planned: bounded inventory-observer caller memory on long busy-host captures — exited callers fold into exact per-module aggregates (named identities, exact counts) instead of holding retained slots, so retained callers stay bounded instead of climbing toward the caller refusal.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N12",
        text: "since 0.7.2 the inventory observer bounds the caller rows it retains on long captures: exited callers fold into exact per-module aggregates instead of holding their rows open.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N13",
        text: "text gains parenthetical tallies plus -v per-row lines, cbom qualification counts inferred use without reading inferred facts, and versions 1–6 stay frozen and byte-stable.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N14",
        text: "the event stream keeps its shape but its edge and instance keys are a superset of the final snapshot (every folded row streamed at least once); the missing keys count exactly into budgets.edges.folded and budgets.instances.folded.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N15",
        text: "the pid is used only through the held pidfd bracket; no pid number is published.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N16",
        text: "the streamed keys are then a superset of the snapshot, and the missing keys count exactly into budgets.edges.folded — never silently lost.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N17",
        text: "the streamed keys are then a superset of the snapshot, and the missing keys count exactly into budgets.instances.folded — never silently lost.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N18",
        text: "then the subset refuses with incomplete_provider, the summary reads key operations: <file>'s function table cannot be verified without --manifest; rerun with --manifest (naming the provider by its file name; with zero or several modules the line stays generic, provider function tables ...), and per-key rows need a rerun with --manifest <manifest.json>.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N19",
        text: "this shape is also named ki-v072-proxy-phantom-inflight in the proxy outer-layer judge.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N20",
        text: "version 8 is taken by the separate provider-information section; versions 1–7 stay frozen and byte-stable.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N21",
        text: "with the opt-in but a refused semantic subset (unverifiable scan tables, see above), it names the rerun instead: key operations: <file>'s function table cannot be verified without --manifest; rerun with --manifest (with zero or several modules the line stays generic, provider function tables ...); when the refusal happens on the manifest path, it instead reads key operations: <file>'s function table cannot be verified from the supplied --manifest inputs; check the manifest.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N22",
        text: "with the pause armed (the default), descendants are stopped too, but only briefly: the first time a member of the run cgroup maps an executable file the capture has not seen, the kernel stops it (sigstop) before it runs that file's code.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N23",
        text: "--pause never still does not pause the command you name, but it no longer disables these descendant first-map stops.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N24",
        text: "callers[] carries only retained (live) incarnations: a caller whose process provably exited or exec-retired keeps its row until a published presentation has rendered it, then the row leaves callers[] and its edges and instances leave edges[], instances[] and semantic_edges[], folding into the new per-module departed_use aggregate (exact counts, mechanism rows in the edge-row shape, and named identities up to the documented bounds).",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N25",
        text: "departed_use (v0.7.2) is null, or this module's exact aggregate of folded departed callers: proven-exited caller rows whose edges and instances left the snapshot after a presentation rendered them.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N26",
        text: "first_ns is the earliest fold instant, callers/edges the folded rows, entries the exact sums (count, saturated and in_flight rows, first_min_ns/last_max_ns bounds, logical/forwarding split as classified at the fold, per-observation counts and the coverage distribution with its instant bounds), mapping the state/evidence distributions with interruptions, instant bounds and the bounded distinct-reason set (reasons_overflow past 32), semantics.labels the per-label counts, mechanisms one row per folded mechanism id in the edge-row shape (calls/errors summed, operation categories unioned, recency maxed, function/return provenance unioned under the live per-edge bounds with truncated ored; null while no folded row held one), mechanisms_overflow the rows past the 256-per-module / 4096 run-wide bounds (their calls and errors still folded), operations the edge keys summed with the settlement accounted (settled_machines/pending/detached/ open end here; settled_active keeps the machines' category/state distribution under a 64-row bound with its overflow; null while no folded row held claims), instances the folded load lifetimes (state distribution, settled_live rows torn down at the fold, reason distribution, instant bounds, api-return sums, lossy rows and loss reasons), and identities the folded callers' named rows (caller/pid/start_time/incarnation/exe/authority/ lifecycle/lifecycle_reason/instants/exec_observed/ metadata_status) up to the 4096-per-module / 16384 run-wide bounds (identities_saturated, identities_dropped past them).",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N27",
        text: "v0.7.2 names more of the keys behind observed calls, folds exited callers into exact aggregates, and discloses key-operation loss more precisely.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N28",
        text: "run-tree first-map stop (owned run with the pause chain armed on its own run cgroup) a standalone kernel hook on uprobe_mmap reads, for a task in the run cgroup other than the owned child, only the new mapping's vm_exec flag, its address range and its file's superblock device and inode number, and keeps one pending row per stopped member tgid (tgid, that file identity, the hook's monotonic time, the mapping range) plus a bounded clearance table of file identities.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
];
// BASE-VENDOR-END

fn keyops_corpus_oracle_fold(s: &str) -> String {
    // Own ASCII fold for the acceptance-corpus oracle (calls NO
    // guard fn): lowercase, every char outside [a-z0-9-] to a
    // space (apostrophe kept ONLY between ASCII alphanumerics,
    // like the guard -- a boundary apostrophe is a quote, not
    // a word char), collapse. Agrees with the guard fold exactly
    // on ASCII+ZWSP inputs (the NFKC/TYPO tables have no ASCII
    // keys -- min key 0xA0 both -- and ZWSP is in neither table,
    // so both sides map it to space); anything else panics LOUD
    // (agreement domain, fail closed).
    for c in s.chars() {
        assert!(
            c.is_ascii() || c == '\u{200b}',
            "corpus oracle agreement domain exceeded: {c:?}"
        );
    }
    let lowered: String = s.chars().flat_map(|c| c.to_lowercase()).collect();
    let chars: Vec<char> = lowered.chars().collect();
    let mut out = String::new();
    for (i, &c) in chars.iter().enumerate() {
        let word_char = c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
        let apos_kept = c == '\''
            && i > 0
            && i + 1 < chars.len()
            && chars[i - 1].is_ascii_alphanumeric()
            && chars[i + 1].is_ascii_alphanumeric();
        if word_char || apos_kept {
            out.push(c);
        } else {
            out.push(' ');
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

struct KeyopsCorpusSpan {
    words: Vec<String>,
    // Byte ranges (line index, start, end) of the span's content
    // parts, one per snippet line it touches. Ranges never span
    // newlines; backticks are ASCII so boundaries are always
    // char boundaries.
    ranges: Vec<(usize, usize, usize)>,
}

fn keyops_corpus_find_block_close(lines: &[&str], idx: usize) -> Option<usize> {
    // Own clean-block predicate (same block rule the guard
    // implements, separate code): line IDX must start with
    // `<!--`. Returns the close line index, or None when no
    // clean block opens here.
    let raw = lines[idx];
    if !raw.starts_with("<!--") {
        return None;
    }
    if let Some(k) = raw.find("-->")
        && k + 3 < raw.len()
    {
        return None;
    }
    if raw.ends_with("-->") {
        if raw.get(4..).is_some_and(|tail| tail.contains("<!--")) {
            return None;
        }
        return Some(idx);
    }
    let mut j = idx + 1;
    while j < lines.len() {
        let lj = lines[j];
        if lj.contains("<!--") || lj.contains("-->") {
            if lj.ends_with("-->") && !lj.contains("<!--") && lj.matches("-->").count() == 1 {
                return Some(j);
            }
            return None;
        }
        j += 1;
    }
    None
}

/// Typed fence refusal from the corpus oracle: the oracle
/// classifies fences through the SAME shared routine as both
/// streams (one routine, three callers), so a malformed fence
/// of any shape -- including a word-empty one -- refuses here
/// exactly when the streams refuse, instead of yielding a span
/// the word-only checks cannot pin.
#[derive(Debug)]
struct KeyopsCorpusFenceRefusal {
    kind: &'static str,
    line: usize,
}

fn keyops_corpus_code_spans(
    snippet: &str,
) -> Result<Vec<KeyopsCorpusSpan>, KeyopsCorpusFenceRefusal> {
    // Independent multi-line code matcher for the acceptance
    // corpus (own code-span scanner, own fold; does NOT use the
    // tip lexer or the strict splitter): fence lines go through
    // the SHARED canonical routine (third caller), clean-block
    // drops, blank-line reset, and same-length backtick runs
    // carried across lines (a run only closes a run of its own
    // length; other runs inside a span are literal). Unclosed
    // spans run to the fence/blank/EOF. Returns one span per
    // code run with folded words plus content ranges for
    // blanking -- or a typed fence refusal (malformed line, or
    // unclosed fence at EOF): a malformed fence of any shape,
    // including a word-empty one, refuses instead of yielding a
    // span the word-only checks cannot pin. A refdef-shaped
    // line carrying a backtick panics LOUD (blanking must not
    // alter label collection: both stream runs share the same
    // defs only when no refdef line carries a code span).
    let mut spans: Vec<KeyopsCorpusSpan> = Vec::new();
    let mut cur_text: Vec<String> = Vec::new();
    let mut cur_ranges: Vec<(usize, usize, usize)> = Vec::new();
    let mut olen: Option<usize> = None;
    let mut fence_tracker = KeyopsFenceTracker {
        open: None,
        offense: None,
    };
    fn flush(
        spans: &mut Vec<KeyopsCorpusSpan>,
        cur_text: &mut Vec<String>,
        cur_ranges: &mut Vec<(usize, usize, usize)>,
    ) {
        if !cur_text.is_empty() {
            spans.push(KeyopsCorpusSpan {
                words: keyops_corpus_oracle_fold(&cur_text.join("\n"))
                    .split_whitespace()
                    .map(str::to_string)
                    .collect(),
                ranges: std::mem::take(cur_ranges),
            });
            cur_text.clear();
        }
    }
    let lines: Vec<&str> = snippet.split('\n').collect();
    let mut idx = 0;
    while idx < lines.len() {
        let raw = lines[idx];
        let t = raw.trim_start();
        if t.starts_with("```") || t.starts_with("~~~") {
            // Shared routine (third caller): canonical markers
            // toggle without emitting spans; a malformed line
            // refuses typed with its snippet line (fail closed:
            // a word-empty malformation yields no pinnable
            // words, so spanning it would false-green C1/C2).
            match keyops_fence_step(&mut fence_tracker, t, idx + 1) {
                KeyopsFenceLine::Malformed => {
                    return Err(KeyopsCorpusFenceRefusal {
                        kind: "NONCANONICAL_FENCE",
                        line: idx + 1,
                    });
                }
                KeyopsFenceLine::Marker => {}
                KeyopsFenceLine::Content | KeyopsFenceLine::Prose => {
                    unreachable!("shared step never reports content/prose for a fence-looking line")
                }
            }
            if olen.is_some() {
                flush(&mut spans, &mut cur_text, &mut cur_ranges);
                olen = None;
            }
            idx += 1;
            continue;
        }
        if fence_tracker.open.is_some() {
            // One span per fence content line (whole line).
            spans.push(KeyopsCorpusSpan {
                words: keyops_corpus_oracle_fold(raw)
                    .split_whitespace()
                    .map(str::to_string)
                    .collect(),
                ranges: vec![(idx, 0, raw.len())],
            });
            idx += 1;
            continue;
        }
        if olen.is_none()
            && let Some(close) = keyops_corpus_find_block_close(&lines, idx)
        {
            idx = close + 1;
            continue;
        }
        if raw.trim().is_empty() {
            if olen.is_some() {
                flush(&mut spans, &mut cur_text, &mut cur_ranges);
                olen = None;
            }
            idx += 1;
            continue;
        }
        if raw.starts_with('[') && !raw.starts_with("[^") && raw.contains('`') {
            let j = raw.find(']').unwrap_or(0);
            assert!(
                !(j > 0 && raw.as_bytes().get(j + 1) == Some(&b':')),
                "corpus oracle: backtick in refdef: {:?}",
                raw.get(..40).unwrap_or(raw)
            );
        }
        // Own same-length run splitter with byte positions.
        let bytes = raw.as_bytes();
        let mut i = 0;
        let mut part_start = 0;
        let mut in_code = olen.is_some();
        if in_code {
            part_start = 0;
        }
        while i < bytes.len() {
            if bytes[i] == b'`' {
                let mut j = i;
                while j < bytes.len() && bytes[j] == b'`' {
                    j += 1;
                }
                if !in_code {
                    in_code = true;
                    olen = Some(j - i);
                    part_start = j;
                } else if Some(j - i) == olen {
                    if i > part_start {
                        cur_text.push(raw[part_start..i].to_string());
                        cur_ranges.push((idx, part_start, i));
                    }
                    flush(&mut spans, &mut cur_text, &mut cur_ranges);
                    in_code = false;
                    olen = None;
                    part_start = j;
                } else {
                    // Foreign-length run inside a span: literal
                    // content (part_start stays put).
                }
                i = j;
            } else {
                i += raw[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
            }
        }
        if in_code {
            // Line ends inside a span: content through EOL is
            // code; the span carries (CommonMark).
            if bytes.len() > part_start {
                cur_text.push(raw[part_start..].to_string());
                cur_ranges.push((idx, part_start, bytes.len()));
            }
        } else {
            olen = None;
        }
        idx += 1;
    }
    if olen.is_some() {
        flush(&mut spans, &mut cur_text, &mut cur_ranges);
    }
    // Malformed lines already returned above, so finish() here
    // can only report an unclosed opener (same attribution as
    // the strict stream).
    if let Some(oline) = keyops_fence_finish(&fence_tracker) {
        return Err(KeyopsCorpusFenceRefusal {
            kind: "UNTERMINATED_FENCE",
            line: oline,
        });
    }
    Ok(spans)
}

fn keyops_corpus_blank_code(snippet: &str, spans: &[KeyopsCorpusSpan]) -> String {
    // Replace every span content byte with `.`: the guard lexes
    // the blanked copy identically (backticks, fences, markers
    // and line breaks untouched; `.` folds to space and keeps
    // lines non-blank so no span reset differs), but no code
    // word survives. The stream difference is exactly the
    // code-derived words.
    let mut buf = snippet.as_bytes().to_vec();
    let mut bases = Vec::new();
    let mut off = 0;
    for line in snippet.split('\n') {
        bases.push(off);
        off += line.len() + 1;
    }
    for span in spans {
        for &(line_idx, start, end) in &span.ranges {
            let base = bases[line_idx];
            for b in buf[base + start..base + end].iter_mut() {
                *b = b'.';
            }
        }
    }
    String::from_utf8(buf).expect("oracle blanking keeps UTF-8")
}

fn keyops_corpus_check_diff(
    full_words: &[&str],
    blanked_words: &[&str],
    spans: &[KeyopsCorpusSpan],
) -> bool {
    // C1 occurrence fidelity: the multiset difference between
    // the full and code-blanked streams must equal exactly the
    // oracle's span words. Deleting (or duplicating) any code
    // occurrence breaks the counts; duplicate prose occurrences
    // cancel out (present in both runs).
    use std::collections::HashMap;
    let mut counts: HashMap<&str, isize> = HashMap::new();
    for w in full_words {
        *counts.entry(w).or_insert(0) += 1;
    }
    for w in blanked_words {
        *counts.entry(w).or_insert(0) -= 1;
    }
    let mut want: HashMap<&str, isize> = HashMap::new();
    for span in spans {
        for w in &span.words {
            *want.entry(w.as_str()).or_insert(0) += 1;
        }
    }
    counts.retain(|_, c| *c != 0);
    want.retain(|_, c| *c != 0);
    counts == want
}

fn keyops_corpus_check_ordered(stream_words: &[&str], spans: &[KeyopsCorpusSpan]) -> bool {
    // C2 ordered disjoint contiguity: every span's words appear
    // as one contiguous slice, spans in snippet order at
    // strictly increasing positions. Kills scattering and
    // cross-span reordering (the multiset check is blind to
    // both). Word-empty spans match vacuously.
    let mut pos = 0;
    for span in spans {
        if span.words.is_empty() {
            continue;
        }
        let mut found = None;
        let mut k = pos;
        while k + span.words.len() <= stream_words.len() {
            if stream_words[k..k + span.words.len()]
                .iter()
                .zip(span.words.iter())
                .all(|(a, b)| a == &b.as_str())
            {
                found = Some(k + span.words.len());
                break;
            }
            k += 1;
        }
        match found {
            Some(end) => pos = end,
            None => return false,
        }
    }
    true
}

/// Acceptance corpus (controller fix17 ruling; occurrence-aware
/// oracle): every probe from the Devin, hy4f and GLM reviews of
/// fix12-fix18, run through the BASE guard (b25542c4d, vendored
/// above) and the tip guard. Hard rules: (1) base-HIT implies
/// tip fires (HIT or REFUSE) -- a base-caught probe the tip
/// passes is a regression and blocks; there is NO overmatch
/// category (unknown tag-shaped tokens are visible text, so the
/// bare-tag probes HIT); (2) code text is preserved exactly,
/// judged by the independent oracle above: C1 multiset
/// difference between the full and code-blanked streams equals
/// the span words (occurrence fidelity -- duplicates cancel),
/// C2 ordered disjoint contiguity (no scattering or reorder),
/// or the oracle fails closed with a typed fence refusal that
/// must coincide with a tip refusal (same shared routine).
/// The tip needle check is the guard's own contains-match
/// (mirrors keyops_check_forbidden_lenient exactly -- a
/// stronger oracle here would pass while the guard misses).
/// Base-miss probes are tabulated for the v0.8.0 list, not
/// asserted. Prints one table row per probe (run with
/// --nocapture for corpus.log).
/// Every oracle-refused probe has a typed expected outcome
/// below (name, kind, snippet line), asserted by exact
/// equality; the refused set must equal the table exactly, so
/// a bypass that skips a refusal (or an unexpected new one)
/// fails even though refused probes contribute zero spans.
const KEYOPS_CORPUS_ORACLE_REFUSALS: &[(&str, &str, usize)] = &[
    ("tilde-trailing-close-n08", "NONCANONICAL_FENCE", 3),
    ("backtick-trailing-close-n08", "NONCANONICAL_FENCE", 3),
    ("longer-close-n08", "NONCANONICAL_FENCE", 3),
    ("shorter-close-n08", "NONCANONICAL_FENCE", 3),
    ("mismatched-char-n08", "NONCANONICAL_FENCE", 3),
    ("unclosed-fence-n08", "UNTERMINATED_FENCE", 1),
    ("badopener-info-n08", "NONCANONICAL_FENCE", 1),
];
