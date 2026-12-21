
fn keyops_unescape_rust(lit: &str) -> String {
    let chars: Vec<char> = lit.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        i += 1;
        if c != '\\' {
            out.push(c);
            continue;
        }
        let d = *chars
            .get(i)
            .unwrap_or_else(|| panic!("keyops: trailing backslash"));
        i += 1;
        match d {
            '\n' => {
                while i < chars.len() && (chars[i] == ' ' || chars[i] == '\t') {
                    i += 1;
                }
            }
            'n' => out.push('\n'),
            't' => out.push('\t'),
            '"' => out.push('"'),
            '\\' => out.push('\\'),
            other => panic!("keyops: unhandled Rust escape: {other:?}"),
        }
    }
    out
}

fn keyops_extract_literal(
    lines: &[&str],
    anchor_trimmed: &str,
    ordinal: usize,
    id: &str,
) -> String {
    let mut seen = 0;
    let mut at = None;
    for (i, line) in lines.iter().enumerate() {
        if line.trim() == anchor_trimmed {
            seen += 1;
            if seen == ordinal {
                at = Some(i);
                break;
            }
        }
    }
    let mut j = at.unwrap_or_else(|| {
        keyops_fail(
            Some(id),
            Some("anchor"),
            format!("row={id}: producer anchor {anchor_trimmed:?} has fewer than {ordinal} hits"),
        )
    });
    while !lines[j].contains('"') {
        j += 1;
    }
    let mut buf = lines[j]
        .split_once('"')
        .map(|(_, rest)| rest.to_string())
        .unwrap_or_default();
    let mut k = j;
    loop {
        let chars: Vec<char> = buf.chars().collect();
        let mut esc = false;
        let mut end = None;
        let mut pos = 0;
        let mut ci = 0;
        while ci < chars.len() {
            let c = chars[ci];
            ci += 1;
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                end = Some(pos);
                break;
            }
            pos += c.len_utf8();
        }
        if let Some(p) = end {
            buf.truncate(p);
            return keyops_unescape_rust(&buf);
        }
        k += 1;
        buf.push('\n');
        buf.push_str(lines[k]);
    }
}

type KeyopsScopeKey<'a> = (
    &'a str,
    &'a str,
    Option<&'a str>,
    &'a str,
    Option<&'a str>,
    bool,
);

/// Typed failure record for swept guards: every swept failure
/// carries its row (if any) and kind, plus the legacy human
/// message (byte-identical to the pre-typed panics, so human logs
/// do not change). The sweep harness downcasts this struct --
/// it never parses log text.
#[derive(Debug)]
struct KeyopsFailure {
    row: Option<String>,
    kind: Option<String>,
    message: String,
}

fn keyops_fail(row: Option<&str>, kind: Option<&str>, message: String) -> ! {
    // Ordinary runs (no sweep record requested): legacy plain-string
    // panic -- the hook renders the human message exactly once, as
    // before typed outcomes existed. Sweep runs take the struct path
    // below so the harness can downcast typed fields.
    if std::env::var_os("KEYOPS_OUTCOME_PATH").is_none() {
        panic!("{message}");
    }
    std::panic::panic_any(KeyopsFailure {
        row: row.map(str::to_string),
        kind: kind.map(str::to_string),
        message,
    })
}

fn keyops_json_field(value: Option<&str>) -> String {
    match value {
        None => "null".to_string(),
        Some(s) => {
            assert!(
                s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_#.:/".contains(c)),
                "keyops: outcome field needs JSON escaping: {s:?}"
            );
            format!("\"{s}\"")
        }
    }
}

/// Anchored grammar for FROZEN strict-check panics (the strict
/// check offers no typed channel by controller ruling, so the
/// harness classifies its two message shapes here): full-payload
/// match only, anything else is None (→ kind `internal`).
/// Shapes: `row={id} (forbidden claim matched in normalized
/// stream of {file}); evidence: ...`,
/// `REFUSAL kind={KIND} file={file}[ line={n}][ char={c}]`,
/// `release span missing: {file} {heading}`.
fn keyops_parse_frozen_outcome(msg: &str) -> Option<(Option<String>, Option<String>)> {
    if let Some(rest) = msg.strip_prefix("row=") {
        let (id, tail) = rest.split_once(' ')?;
        let tail = tail
            .strip_prefix("(forbidden claim matched in normalized stream of ")
            .or_else(|| {
                tail.strip_prefix("(forbidden 0.8.0 claim matched in normalized stream of ")
            })
            .or_else(|| tail.strip_prefix("(forbidden 0.8.0 claim matched in folded stream of "))?;
        let (file, tail) = tail.split_once("); evidence: ")?;
        if file.is_empty() || tail.is_empty() {
            return None;
        }
        if (!id.starts_with('N') && !id.starts_with('F'))
            || id.len() < 2
            || !id[1..].chars().all(|c| c.is_ascii_digit())
        {
            return None;
        }
        return Some((Some(id.to_string()), Some("forbidden".to_string())));
    }
    if let Some(rest) = msg.strip_prefix("REFUSAL kind=") {
        let (kind, tail) = rest.split_once(" file=")?;
        if kind.is_empty() || !kind.chars().all(|c| c.is_ascii_uppercase() || c == '_') {
            return None;
        }
        let mut parts = tail.split(' ');
        let file = parts.next()?;
        if file.is_empty() {
            return None;
        }
        let mut line_no: Option<&str> = None;
        for part in parts {
            if let Some(num) = part.strip_prefix("line=") {
                if num.is_empty() || !num.chars().all(|c| c.is_ascii_digit()) {
                    return None;
                }
                line_no = Some(num);
            } else {
                let hex = part.strip_prefix("char=U+")?;
                if hex.is_empty() || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
                    return None;
                }
            }
        }
        // Fence refusals name file and line; every other kind
        // keeps its frozen row-less shape.
        if (kind == "NONCANONICAL_FENCE" || kind == "UNTERMINATED_FENCE")
            && let Some(num) = line_no
        {
            return Some((
                Some(format!("{file}:{num}")),
                Some(format!("refusal-{}", kind.to_lowercase())),
            ));
        }
        return Some((None, Some(format!("refusal-{}", kind.to_lowercase()))));
    }
    if let Some(rest) = msg.strip_prefix("release span missing: ") {
        let (file, heading) = rest.split_once(' ')?;
        if file.is_empty() || !heading.starts_with("## ") {
            return None;
        }
        return Some((None, Some("span_missing".to_string())));
    }
    None
}

/// Sweep outcome harness: runs one swept test. Ordinary runs (no
/// `KEYOPS_OUTCOME_PATH`: full target, CI) execute the body
/// directly with zero behavior change -- failures are the legacy
/// plain-string panics via `keyops_fail`, hook fires once. Sweep
/// runs catch the outcome, write a typed JSON outcome record
/// (test, rc, row, kind), then re-panic the human message (same
/// rc; the sweep ignores stderr, where the original hook line also
/// appears -- `catch_unwind` does not suppress the hook). Struct
/// payloads downcast to their typed fields; frozen strict strings
/// go through the anchored grammar; anything else unparseable is
/// kind `internal` (a bug signal, never an expectation), and a
/// non-string, non-struct payload resumes unwinding untouched.
fn keyops_run_recorded(test: &'static str, body: impl FnOnce() + std::panic::UnwindSafe) {
    let Some(record_to) = std::env::var_os("KEYOPS_OUTCOME_PATH") else {
        body();
        return;
    };
    let result = std::panic::catch_unwind(body);
    let (rc, row, kind, message) = match result {
        Ok(()) => (0, None, None, None),
        Err(payload) => match payload.downcast::<KeyopsFailure>() {
            Ok(failure) => (101, failure.row, failure.kind, Some(failure.message)),
            Err(payload) => {
                let msg = payload
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()));
                match msg {
                    Some(msg) => match keyops_parse_frozen_outcome(&msg) {
                        Some((row, kind)) => (101, row, kind, Some(msg)),
                        None => (101, None, Some("internal".to_string()), Some(msg)),
                    },
                    None => {
                        keyops_write_record(&record_to, test, 101, None, None);
                        std::panic::resume_unwind(payload);
                    }
                }
            }
        },
    };
    keyops_write_record(&record_to, test, rc, row.as_deref(), kind.as_deref());
    if rc != 0 {
        panic!(
            "{}",
            message.unwrap_or_else(|| "keyops: unknown failure".to_string())
        );
    }
}

fn keyops_write_record(
    path: &std::ffi::OsStr,
    test: &str,
    rc: i32,
    row: Option<&str>,
    kind: Option<&str>,
) {
    let record = format!(
        "{{\"test\": \"{test}\", \"rc\": {rc}, \"row\": {}, \"kind\": {}}}",
        keyops_json_field(row),
        keyops_json_field(kind)
    );
    if let Some(parent) = std::path::Path::new(path).parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).expect("keyops outcome dir");
    }
    std::fs::write(path, format!("{record}\n")).expect("keyops outcome write");
}

fn keyops_check_scopes(k_only: bool) {
    let mut order: Vec<KeyopsScopeKey<'_>> = Vec::new();
    for row in KEYOPS_UNITS {
        if (row.class == "K") != k_only {
            continue;
        }
        let key = (
            row.id.split('#').next().unwrap_or(row.id),
            row.file,
            row.after,
            row.start,
            row.end,
            row.shape_is_table,
        );
        if !order.iter().any(|seen| seen == &key) {
            order.push(key);
        }
    }
    let mut checked_scopes = 0;
    for (sid, file, after, start, end, is_table) in order {
        let rows: Vec<&KeyopsUnitRow> = KEYOPS_UNITS
            .iter()
            .filter(|row| {
                row.file == file
                    && row.after == after
                    && row.start == start
                    && row.end == end
                    && row.shape_is_table == is_table
            })
            .collect();
        if rows.is_empty() {
            keyops_fail(None, Some("internal"), format!("scope {sid} has no rows"));
        }
        let mut by_index = rows;
        by_index.sort_by_key(|row| row.index);
        for (pos, row) in by_index.iter().enumerate() {
            if row.index != pos {
                keyops_fail(
                    Some(row.id),
                    Some("internal"),
                    format!("scope {sid}: row index gap at {}", row.id),
                );
            }
        }
        let text = read(file);
        let lines: Vec<&str> = text.lines().collect();
        let scope = keyops_resolve_scope(&lines, after, start, end, by_index[0].id);
        let got = if is_table {
            keyops_extract_table_rows(scope)
        } else {
            keyops_extract_units(scope)
        };
        let want: Vec<String> = by_index.iter().map(|row| row.parts.concat()).collect();
        if got.len() != want.len() {
            keyops_fail(
                Some(by_index[0].id),
                Some("count"),
                format!(
                    "scope {sid} ({file}): extracted {} units, registry has {}; evidence: {}",
                    got.len(),
                    want.len(),
                    by_index[0].evidence
                ),
            );
        }
        for (pos, (g, w)) in got.iter().zip(want.iter()).enumerate() {
            if g != w {
                keyops_fail(
                    Some(by_index[pos].id),
                    Some("equality"),
                    format!(
                        "row={} (scope {sid} unit {pos}): unit text changed; evidence: {}",
                        by_index[pos].id, by_index[pos].evidence
                    ),
                );
            }
        }
        checked_scopes += 1;
    }
    if checked_scopes == 0 {
        keyops_fail(
            None,
            Some("internal"),
            "no keyops scopes checked".to_string(),
        );
    }
}

fn keyops_surface_files() -> Vec<std::path::PathBuf> {
    fn collect(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in
            fs::read_dir(dir).unwrap_or_else(|error| panic!("read {}: {error}", dir.display()))
        {
            let path = entry.expect("docs directory entry").path();
            if path.is_dir() {
                collect(&path, out);
            } else if path.extension().and_then(|ext| ext.to_str()) == Some("md") {
                out.push(path);
            }
        }
    }
    let mut out = vec![
        std::path::PathBuf::from("README.md"),
        std::path::PathBuf::from("CHANGELOG.md"),
    ];
    collect(std::path::Path::new("docs"), &mut out);
    collect(std::path::Path::new("deploy"), &mut out);
    out.sort();
    out
}

fn keyops_check_forbidden() {
    assert!(!KEYOPS_FORBIDDEN.is_empty(), "no forbidden rows");
    for row in KEYOPS_FORBIDDEN {
        assert!(
            !row.text.is_empty(),
            "row={} is an empty needle (matches everything)",
            row.id
        );
    }
    for (file, heading) in [
        (
            "docs/known-limitations.md",
            Some("## Known limitations in 0.7.2"),
        ),
        ("CHANGELOG.md", Some("## [0.7.2] - 2026-12-05")),
        ("docs/releases/v0.7.2.md", None),
    ] {
        let path = std::path::PathBuf::from(file);
        let stream = keyops_file_stream(&path, file, heading);
        for row in KEYOPS_FORBIDDEN {
            assert!(
                !stream.contains(row.text),
                "row={} (forbidden claim matched in normalized stream of {file}); evidence: {}",
                row.id,
                row.evidence
            );
        }
    }
}

fn keyops_check_forbidden_lenient() {
    if KEYOPS_FORBIDDEN_LENIENT.is_empty() {
        keyops_fail(
            None,
            Some("internal"),
            "no lenient forbidden rows".to_string(),
        );
    }
    for row in KEYOPS_FORBIDDEN_LENIENT {
        if row.text.is_empty() {
            keyops_fail(
                Some(row.id),
                Some("internal"),
                format!("row={} is an empty needle (matches everything)", row.id),
            );
        }
    }
    for path in keyops_surface_files() {
        let rel = path.to_str().expect("UTF-8 documentation path");
        let stream = format!(" {} ", keyops_file_stream_lenient(&path, rel));
        for row in KEYOPS_FORBIDDEN_LENIENT {
            let needle = format!(" {} ", row.text);
            if stream.contains(&needle) {
                keyops_fail(
                    Some(row.id),
                    Some("forbidden"),
                    format!(
                        "row={} (forbidden claim matched in lenient stream of {rel}); evidence: {}",
                        row.id, row.evidence
                    ),
                );
            }
        }
    }
}

/// The built version's CHANGELOG heading tail: ` - YYYY-MM-DD` only.
/// Undated and ` - UNRELEASED` are refused, so a release cannot ship
/// undated; a genuine `## [Unreleased]` section is a heading of its own.
fn release_heading_dated(tail: &str) -> bool {
    let date = tail.strip_prefix(" - ").unwrap_or("");
    date.len() == 10
        && date.chars().enumerate().all(|(at, c)| match at {
            4 | 7 => c == '-',
            _ => c.is_ascii_digit(),
        })
}

#[test]
fn release_heading_refuses_undated_and_unreleased() {
    for tail in [
        "",
        " - UNRELEASED",
        " - 2026-12-1",
        " - 2026/12/18",
        "2026-12-18",
    ] {
        assert!(!release_heading_dated(tail), "{tail:?}");
    }
    assert!(release_heading_dated(" - 2026-12-18"));
}

fn keyops_080_contains(haystack: &str, needle: &str) -> bool {
    // Word-boundary match for the 0.8.0 legs: both sides are
    // space-padded so a needle never matches inside a longer
    // word (`Mono new options` must not trip F02). Both sides
    // are already folded/lowercased by the caller. Sentence
    // boundaries are not segments: a needle spanning a full
    // stop still matches (documented at the table).
    format!(" {haystack} ").contains(&format!(" {needle} "))
}

/// The absolute compatibility phrases removed from the 0.8.0
/// release surfaces must not return there: the 0.8.0 and 0.8.1 notes
/// files, the 0.8.0 and 0.8.1 changelog spans, the whole README and
/// overview files, and the live known-limitations surface (head plus
/// the newest release section). Each phrase is checked twice per
/// surface. Folded leg first (row-attributed RED for punctuation/markup
/// variants), on the non-strict stream on all seven surfaces. Then
/// the exact leg: on the strict stream for the notes and the
/// changelog spans (refusal grammar applies there), on the same
/// non-strict stream for README, overview and known-limitations
/// (no refusal grammar there: those files legitimately use
/// emphasis markup). Frozen history (v0.7.x notes, CHANGELOG at or
/// below 0.7.3, older known-limitations sections) is outside every
/// span.
fn keyops_check_forbidden_080() {
    assert!(!KEYOPS_FORBIDDEN_080.is_empty(), "no 0.8.0 forbidden rows");
    for row in KEYOPS_FORBIDDEN_080 {
        assert!(
            !row.text.is_empty(),
            "row={} is an empty needle (matches everything)",
            row.id
        );
        assert!(
            !keyops_normalize_080_text(row.text).is_empty(),
            "row={} folds to an empty needle (matches everything)",
            row.id
        );
    }
    // The 0.8.0 notes and changelog section, and the 0.8.1 ones after
    // them: a later release's text must not bring a forbidden claim back.
    for (file, version) in [
        ("docs/releases/v0.8.0.md", None),
        ("CHANGELOG.md", Some("0.8.0")),
        ("docs/releases/v0.8.1.md", None),
        ("CHANGELOG.md", Some("0.8.1")),
    ] {
        let path = std::path::PathBuf::from(file);
        let heading = version.map(|version| {
            keyops_resolve_changelog_heading(&keyops_read_text(&path, file), file, version)
        });
        let heading = heading.as_deref();
        let base = keyops_file_stream_nonstrict(&path, file, heading);
        let stream = keyops_file_stream(&path, file, heading);
        keyops_assert_no_forbidden_080(&base, &stream, file);
    }
    for file in ["README.md", "docs/overview.md"] {
        let path = std::path::PathBuf::from(file);
        // Non-strict base: whole live files legitimately use
        // emphasis markup, which strict refusal detection rejects.
        let base = keyops_file_stream_nonstrict(&path, file, None);
        keyops_assert_no_forbidden_080(&base, &base, file);
    }
    let file = "docs/known-limitations.md";
    let base = keyops_file_stream_kl_current(&std::path::PathBuf::from(file), file);
    keyops_assert_no_forbidden_080(&base, &base, file);
}

/// Both legs for one surface: the folded leg on `base`, then the exact
/// leg on `stream` (strict where refusal grammar applies, else `base`).
fn keyops_assert_no_forbidden_080(base: &str, stream: &str, file: &str) {
    let folded = keyops_normalize_080_text(base);
    for row in KEYOPS_FORBIDDEN_080 {
        assert!(
            !keyops_080_contains(&folded, &keyops_normalize_080_text(row.text)),
            "row={} (forbidden 0.8.0 claim matched in folded stream of {file}); evidence: {}",
            row.id,
            row.evidence
        );
    }
    for row in KEYOPS_FORBIDDEN_080 {
        assert!(
            !keyops_080_contains(stream, row.text),
            "row={} (forbidden 0.8.0 claim matched in normalized stream of {file}); evidence: {}",
            row.id,
            row.evidence
        );
    }
}

fn keyops_check_quotes() {
    for row in KEYOPS_QUOTES {
        let text = read(row.producer.file);
        let lines: Vec<&str> = text.lines().collect();
        let mut emitted = keyops_extract_literal(
            &lines,
            row.producer.anchor_trimmed,
            row.producer.ordinal,
            row.id,
        );
        if !row.from.is_empty() {
            emitted = emitted.replace(row.from, row.to);
        }
        if emitted != row.doc_quote {
            keyops_fail(
                Some(row.id),
                Some("quote"),
                format!(
                    "row={} (quoted string drifted from its producer); evidence: {}",
                    row.id, row.evidence
                ),
            );
        }
    }
}

fn keyops_check_producers() {
    for row in KEYOPS_PRODUCERS {
        let text = read(row.producer.file);
        let lines: Vec<&str> = text.lines().collect();
        let emitted = keyops_extract_literal(
            &lines,
            row.producer.anchor_trimmed,
            row.producer.ordinal,
            row.id,
        );
        if emitted != row.expected {
            keyops_fail(
                Some(row.id),
                Some("producer"),
                format!(
                    "row={} (producer string changed); evidence: {}",
                    row.id, row.evidence
                ),
            );
        }
    }
}

fn keyops_check_lines() {
    for row in KEYOPS_LINES {
        let text = read(row.file);
        let lines: Vec<&str> = text.lines().collect();
        let mut base = 0;
        if let Some(mark) = row.after_trimmed {
            base = lines
                .iter()
                .position(|line| line.trim() == mark)
                .unwrap_or_else(|| {
                    keyops_fail(
                        Some(row.id),
                        Some("anchor"),
                        format!("row={}: after anchor missing: {mark:?}", row.id),
                    )
                })
                + 1;
        }
        let mut top = lines.len();
        if let Some(mark) = row.end_trimmed {
            top = lines[base..]
                .iter()
                .position(|line| line.trim() == mark)
                .unwrap_or_else(|| {
                    keyops_fail(
                        Some(row.id),
                        Some("anchor"),
                        format!("row={}: end anchor missing: {mark:?}", row.id),
                    )
                })
                + base;
        }
        let hits = lines[base..top]
            .iter()
            .filter(|line| line.trim() == row.line_trimmed)
            .count();
        if hits != 1 {
            keyops_fail(
                Some(row.id),
                Some("line"),
                format!(
                    "row={} ({}): want the exact line once in its region, found {hits}; evidence: {}",
                    row.id, row.file, row.evidence
                ),
            );
        }
    }
}

fn keyops_check_help() {
    for row in KEYOPS_HELP {
        let out = Command::new(env!("CARGO_BIN_EXE_p11scope"))
            .args(row.argv)
            .output()
            .unwrap_or_else(|error| {
                keyops_fail(
                    Some(row.id),
                    Some("help"),
                    format!("row={} (run --help: {error})", row.id),
                )
            });
        if !out.status.success() {
            keyops_fail(
                Some(row.id),
                Some("help"),
                format!(
                    "row={} (--help {:?} exited {})",
                    row.id, row.argv, out.status
                ),
            );
        }
        if !out.stderr.is_empty() {
            keyops_fail(
                Some(row.id),
                Some("help"),
                format!(
                    "row={} (--help {:?} wrote {} stderr bytes)",
                    row.id,
                    row.argv,
                    out.stderr.len()
                ),
            );
        }
        let stdout = String::from_utf8(out.stdout).unwrap_or_else(|error| {
            keyops_fail(
                Some(row.id),
                Some("help"),
                format!("row={} (--help not UTF-8: {error})", row.id),
            )
        });
        if stdout != row.expected_stdout {
            keyops_fail(
                Some(row.id),
                Some("help"),
                format!(
                    "row={} (generated --help {:?} changed); evidence: {}",
                    row.id, row.argv, row.evidence
                ),
            );
        }
    }
}

/// The key-operations truth claims stay closed by enumeration: every
/// release-doc claim site this lane owns is an exact unit row above with
/// its anchor and grounding evidence. Any edit, move, addition, removal
/// or duplication inside a scope fails here until the row carries the new
/// wording with new evidence. Quoted strings compare exactly against
/// their producers, and `--help` rows compare against generated output.
#[test]
fn release_docs_keep_turnover_pause_scan_and_fold_truth() {
    keyops_run_recorded(
        "release_docs_keep_turnover_pause_scan_and_fold_truth",
        || {
            keyops_check_scopes(false);
            keyops_check_quotes();
            keyops_check_producers();
            keyops_check_lines();
            keyops_check_help();
        },
    );
}

/// KI wording rows of the same registry: KI titles, bodies, Since lines,
/// conditional markers and both KI indexes, each an exact unit.
#[test]
fn current_known_issues_name_proxy_zero_call_and_conditional_verdicts() {
    keyops_run_recorded(
        "current_known_issues_name_proxy_zero_call_and_conditional_verdicts",
        || {
            keyops_check_scopes(true);
        },
    );
}

/// Removed false claims must not return in the v0.7.2 release text
/// (the 0.7.2 sections of known-limitations and CHANGELOG, plus the
/// 0.7.2 notes file): each span is reduced to one normalized stream
/// under the allowlist grammar and every normalized forbidden claim
/// must be absent from every stream. Non-allowlist constructs refuse
/// with a typed reason instead of passing.
#[test]
fn release_docs_carry_no_forbidden_claim_units() {
    keyops_run_recorded("release_docs_carry_no_forbidden_claim_units", || {
        keyops_check_forbidden();
    });
}

/// The same removed false claims must not return anywhere else on
/// the release-docs surface either (README, CHANGELOG outside the
/// release span, every docs/deploy page): each whole file reduces
/// to one mechanical word stream (no per-construct handling) and
/// every forbidden word sequence must be absent from every stream.
/// Typed lenient refusals (malformed link destinations,
/// quoted tags, stray comment markers, non-canonical
/// fences) fail closed before streaming; undecodable
/// input refuses too. Everything else is kept.
#[test]
fn release_docs_carry_no_forbidden_claim_units_lenient() {
    keyops_run_recorded(
        "release_docs_carry_no_forbidden_claim_units_lenient",
        || {
            keyops_check_forbidden_lenient();
        },
    );
}

#[test]
fn release_docs_carry_no_forbidden_080_claims() {
    keyops_run_recorded("release_docs_carry_no_forbidden_080_claims", || {
        keyops_check_forbidden_080();
    });
}
