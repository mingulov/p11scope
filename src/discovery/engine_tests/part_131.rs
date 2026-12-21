
/// Classify every `Xxx::new` occurrence in one file's text (fix11
/// fail-closed rule). A recognized `Command` occurrence is guarded
/// when its innermost enclosing call names a guard type, Other when
/// its program is an inline plain allowlisted literal, waited when
/// its own chain reaps, bare when its own chain spawns, and a split
/// otherwise (pure builder: pinned with custody evidence). A
/// non-`Command` occurrence is skipped when enclosed (custody
/// transferred) or spawnless (inert); with a spawn on its own chain
/// it is a complete unguarded site (bare). Every zero-arg `.spawn()`
/// dot a constructor chain covers is consumed; leftovers are orphan
/// splits. Enclosure is a linear sweep over occurrences and paren
/// pairs (both ascending).
fn custody_classify_file(text: &str) -> CustodyFileClasses {
    let chars: Vec<char> = text.chars().collect();
    // Char-based starts: every offset in this file is a char index,
    // and byte-based starts drift past multibyte text above.
    let mut line_starts = vec![0usize];
    for (i, c) in text.chars().enumerate() {
        if c == '\n' {
            line_starts.push(i + 1);
        }
    }
    let line_of = |off: usize| line_starts.partition_point(|&start| start <= off);
    let pairs = custody_paren_pairs(text);
    let dots = custody_spawn_dots(text);
    let mut consumed = vec![false; dots.len()];
    let mut classes = CustodyFileClasses {
        bare: Vec::new(),
        splits: Vec::new(),
        guarded: Vec::new(),
        other: 0,
        waited: 0,
    };
    let mut stack: Vec<(usize, usize)> = Vec::new();
    let mut next_pair = 0;
    for occ in custody_new_occurrences(text) {
        let Some(call_end) = custody_call_end(&chars, occ.open) else {
            classes.splits.push((
                line_of(occ.at),
                format!("{} (unbalanced)", custody_occurrence_token(&occ)),
            ));
            continue;
        };
        while next_pair < pairs.len() && pairs[next_pair].0 < occ.at {
            stack.push(pairs[next_pair]);
            next_pair += 1;
        }
        while stack.last().is_some_and(|&(_, close)| close < call_end) {
            stack.pop();
        }
        let enclosed = stack
            .last()
            .and_then(|&(open, _)| custody_caller_before(&chars, open))
            .as_deref()
            .is_some_and(custody_caller_is_guard);
        let chain = custody_chain_terms(&chars, call_end);
        for dot in &chain.spawn_dots {
            if let Some(pos) = dots.iter().position(|d| d == dot) {
                consumed[pos] = true;
            }
        }
        if !custody_is_command_new(&occ.name) {
            if !enclosed && !chain.spawn_dots.is_empty() {
                classes
                    .bare
                    .push(custody_bare_occurrence(&line_starts, &occ));
            }
            continue;
        }
        if enclosed {
            classes.guarded.push(line_of(occ.at));
            continue;
        }
        if let CustodyNewArg::Literal(lit) = &occ.arg
            && CUSTODY_ALLOWLIST.contains(&custody_basename(lit))
        {
            classes.other += 1;
            continue;
        }
        if chain.waited {
            classes.waited += 1;
            continue;
        }
        if !chain.spawn_dots.is_empty() {
            classes
                .bare
                .push(custody_bare_occurrence(&line_starts, &occ));
            continue;
        }
        classes
            .splits
            .push((line_of(occ.at), custody_occurrence_token(&occ)));
    }
    for (idx, dot) in dots.iter().enumerate() {
        if !consumed[idx] {
            classes
                .splits
                .push((line_of(*dot), String::from("orphan .spawn()")));
        }
    }
    classes.splits.sort_by_key(|&(line, _)| line);
    classes
}

/// One custody-transfer operation: a release word opening a call.
/// `at` is the word's offset, `open` its `(`.
enum CustodyTransferKind {
    IntoInner,
    Forget,
    Replace,
    Swap,
    ManuallyDrop,
}

struct CustodyTransferOp {
    at: usize,
    open: usize,
    kind: CustodyTransferKind,
}

/// Every custody-transfer operation call in `text`, outside strings
/// and comments: `into_inner(`/`forget(` in any spelling (method,
/// path, UFCS, or definition — the definition itself carries a row
/// as the sanctioned mechanism), `replace(`/`swap(` except method
/// calls (`s.replace(`/`v.swap(` are value methods, never custody
/// releases), and `ManuallyDrop::new(`. An optional turbofish is
/// allowed before the paren (`mem::replace::<T>(` still matches):
/// guessing the type arguments would be resolution, so any spelling
/// matches and every match needs a row. Word boundaries hold.
fn custody_transfer_ops(text: &str) -> Vec<CustodyTransferOp> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut idx = 0;
    while idx < chars.len() {
        if let Some(end) = custody_trivia_end(&chars, idx) {
            idx = end;
            continue;
        }
        if let Some(op) = custody_transfer_op_at(&chars, idx) {
            let open = op.open;
            out.push(op);
            idx = open + 1;
            continue;
        }
        idx += 1;
    }
    out
}

/// A transfer op opening at `idx`, if any.
fn custody_transfer_op_at(chars: &[char], idx: usize) -> Option<CustodyTransferOp> {
    if idx > 0 && (chars[idx - 1].is_alphanumeric() || chars[idx - 1] == '_') {
        return None;
    }
    // ManuallyDrop::new goes through the constructor parser, so any
    // path prefix (`std::mem::`, bare) matches.
    if let Some((name, open)) = custody_parse_new_call(chars, idx)
        && (name == "ManuallyDrop::new" || name.ends_with("::ManuallyDrop::new"))
    {
        return Some(CustodyTransferOp {
            at: idx,
            open,
            kind: CustodyTransferKind::ManuallyDrop,
        });
    }
    for (word, kind, method_ok) in [
        ("into_inner", CustodyTransferKind::IntoInner, true),
        ("forget", CustodyTransferKind::Forget, true),
        ("replace", CustodyTransferKind::Replace, false),
        ("swap", CustodyTransferKind::Swap, false),
    ] {
        let want: Vec<char> = word.chars().collect();
        if chars.len() < idx + want.len() || chars[idx..idx + want.len()] != want[..] {
            continue;
        }
        let after = idx + want.len();
        if after < chars.len() && (chars[after].is_alphanumeric() || chars[after] == '_') {
            continue;
        }
        if !method_ok && idx > 0 && chars[idx - 1] == '.' {
            continue;
        }
        if let Some(open) = custody_call_open(chars, after) {
            return Some(CustodyTransferOp {
                at: idx,
                open,
                kind,
            });
        }
    }
    None
}

/// Offset of the call `(` after a transfer word: an optional
/// turbofish may sit between the word and the paren.
fn custody_call_open(chars: &[char], after: usize) -> Option<usize> {
    let mut j = custody_skip_gap(chars, after);
    if j + 1 < chars.len() && chars[j] == ':' && chars[j + 1] == ':' {
        let mut k = custody_skip_gap(chars, j + 2);
        if k < chars.len()
            && chars[k] == '<'
            && let Some(end) = custody_angle_end(chars, k)
        {
            k = end;
        } else {
            return None;
        }
        j = custody_skip_gap(chars, k);
    }
    (j < chars.len() && chars[j] == '(').then_some(j)
}

/// Offset just past the balanced angle group opening at `lt`, or
/// `None` when unbalanced.
fn custody_angle_end(chars: &[char], lt: usize) -> Option<usize> {
    let mut depth = 0;
    let mut j = lt;
    while j < chars.len() {
        if let Some(end) = custody_trivia_end(chars, j) {
            j = end;
            continue;
        }
        match chars[j] {
            '<' => depth += 1,
            '>' => {
                depth -= 1;
                if depth == 0 {
                    return Some(j + 1);
                }
            }
            _ => {}
        }
        j += 1;
    }
    None
}

/// First 40 chars of `text` (char-safe).
fn custody_head40(text: &str) -> String {
    text.chars().take(40).collect()
}

/// Last 40 chars of `text` (char-safe).
fn custody_tail40(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() > 40 {
        chars[chars.len() - 40..].iter().collect()
    } else {
        text.to_string()
    }
}

/// Display token for a transfer op: `into_inner:<receiver>` (up to
/// 40 chars of code before the call) or `<kind>:<first-arg-head>`.
/// Used in messages and as the occurrence half of a transfer-row key.
fn custody_transfer_token(chars: &[char], op: &CustodyTransferOp) -> String {
    let (kind, head) = match op.kind {
        CustodyTransferKind::IntoInner => {
            let mut j = op.at;
            while j > 0 && chars[j - 1].is_whitespace() {
                j -= 1;
            }
            if j > 0 && chars[j - 1] == '.' {
                j -= 1;
                while j > 0 && chars[j - 1].is_whitespace() {
                    j -= 1;
                }
            }
            let end = j;
            while j > 0 && !matches!(chars[j - 1], ';' | '{' | '}' | '(' | '[' | ',' | '=' | '\n') {
                j -= 1;
            }
            let recv: String = chars[j..end].iter().collect();
            ("into_inner", custody_tail40(recv.trim()))
        }
        CustodyTransferKind::Forget => ("forget", custody_first_arg_head(chars, op.open)),
        CustodyTransferKind::Replace => ("replace", custody_first_arg_head(chars, op.open)),
        CustodyTransferKind::Swap => ("swap", custody_first_arg_head(chars, op.open)),
        CustodyTransferKind::ManuallyDrop => {
            ("manuallydrop", custody_first_arg_head(chars, op.open))
        }
    };
    format!("{kind}:{head}")
}

/// Head (first 40 chars) of the first argument of the call whose `(`
/// is at `open`: balanced to a depth-zero `,`/`)`.
fn custody_first_arg_head(chars: &[char], open: usize) -> String {
    let mut j = custody_skip_gap(chars, open + 1);
    let start = j;
    let mut depth = 0;
    while j < chars.len() {
        if let Some(end) = custody_trivia_end(chars, j) {
            j = end;
            continue;
        }
        match chars[j] {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' if depth == 0 => break,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => break,
            _ => {}
        }
        j += 1;
    }
    custody_head40(chars[start..j].iter().collect::<String>().trim())
}

/// True when the `into_inner` at `at` is the release definition
/// itself (`fn into_inner(`): it carries the mechanism row. A `fn`
/// keyword cannot validly precede a call, so calls never match.
fn custody_transfer_is_def(chars: &[char], at: usize) -> bool {
    let mut j = at;
    while j > 0 && chars[j - 1].is_whitespace() {
        j -= 1;
    }
    if j < 2 || chars[j - 2] != 'f' || chars[j - 1] != 'n' {
        return false;
    }
    j == 2 || !(chars[j - 3].is_alphanumeric() || chars[j - 3] == '_')
}

/// The ONLY receiving constructors: an `into_inner` release is
/// valid only textually inside the argument list of a call to one
/// of these (exact caller-path match — a qualified lookalike
/// fails closed). Each entry cites its definition (verified by
/// the gate) and its Drop proof lives in Table M. There are no
/// rows for releases: anything else fails.
const CUSTODY_RECEIVING_CTORS: [(&str, &str, &str); 2] = [
    (
        "SystemScopeChildGuard::new",
        "src/discovery/engine_tests.rs",
        "fn new(child: std::process::Child)",
    ),
    (
        "OwnedMapper::from_child",
        "src/discovery/test_subject.rs",
        "fn from_child(",
    ),
];

/// True when a caller path is exactly an allowlisted receiving
/// constructor. Bare tuples, methods, and path-qualified
/// lookalikes never match: fail closed.
fn custody_caller_is_allowlisted(caller: &str) -> bool {
    CUSTODY_RECEIVING_CTORS
        .iter()
        .any(|(name, _, _)| caller == *name)
}

/// Transfer classification of one file: bare ownership ops and
/// unrowable releases as (1-based line, 1-based column, token),
/// received lines, and release-definition lines.
struct CustodyTransferClasses {
    bare: Vec<(usize, usize, String)>,
    unrowable: Vec<(usize, usize, String)>,
    received: Vec<usize>,
    defs: Vec<usize>,
}

/// Classify every custody-transfer operation in one file's text
/// (fix14 allowlist rule). The single legal release is
/// `ParkedSleep::into_inner` (the only guard-release fn in the
/// crate, pinned separately). An `into_inner` call is received
/// when it appears textually inside the argument list of a call
/// to an allowlisted constructor, else it is unrowable and
/// fails: there are no rows for releases, no nesting
/// exceptions, no classifier. `forget`/`replace`/`swap`/
/// `ManuallyDrop::new` never auto-pass: every occurrence needs
/// an ownership row with a per-site reason. Enclosure is the
/// same linear paren sweep as the spawn classifier.
fn custody_classify_transfers(text: &str) -> CustodyTransferClasses {
    let chars: Vec<char> = text.chars().collect();
    let mut line_starts = vec![0usize];
    for (i, c) in text.chars().enumerate() {
        if c == '\n' {
            line_starts.push(i + 1);
        }
    }
    let pairs = custody_paren_pairs(text);
    let mut classes = CustodyTransferClasses {
        bare: Vec::new(),
        unrowable: Vec::new(),
        received: Vec::new(),
        defs: Vec::new(),
    };
    let mut stack: Vec<(usize, usize)> = Vec::new();
    let mut next_pair = 0;
    for op in custody_transfer_ops(text) {
        let token = custody_transfer_token(&chars, &op);
        let (line, col) = custody_line_col(&line_starts, op.at);
        let is_into_inner = matches!(op.kind, CustodyTransferKind::IntoInner);
        if is_into_inner && custody_transfer_is_def(&chars, op.at) {
            classes.defs.push(line);
            continue;
        }
        let Some(call_end) = custody_call_end(&chars, op.open) else {
            // Malformed into_inner fails via the stricter bucket.
            if is_into_inner {
                classes.unrowable.push((line, col, token));
            } else {
                classes.bare.push((line, col, token));
            }
            continue;
        };
        if !is_into_inner {
            classes.bare.push((line, col, token));
            continue;
        }
        while next_pair < pairs.len() && pairs[next_pair].0 < op.at {
            stack.push(pairs[next_pair]);
            next_pair += 1;
        }
        while stack.last().is_some_and(|&(_, close)| close < call_end) {
            stack.pop();
        }
        if stack
            .last()
            .and_then(|&(open, _)| custody_caller_before(&chars, open))
            .as_deref()
            .is_some_and(custody_caller_is_allowlisted)
        {
            classes.received.push(line);
        } else {
            classes.unrowable.push((line, col, token));
        }
    }
    classes
}

/// Offset just past the raw string whose `r` sits at `r_idx` (the
/// next chars are `"` or `#...#"`), or `None` when no raw string
/// opens there. Shared by the bare-`r` and `br`/`cr`-prefixed arms.
fn custody_raw_string_end(chars: &[char], r_idx: usize) -> Option<usize> {
    let mut hashes = 0;
    while r_idx + 1 + hashes < chars.len() && chars[r_idx + 1 + hashes] == '#' {
        hashes += 1;
    }
    if r_idx + 1 + hashes >= chars.len() || chars[r_idx + 1 + hashes] != '"' {
        return None;
    }
    let mut end = r_idx + 2 + hashes;
    while end < chars.len()
        && !(chars[end] == '"' && chars[end + 1..].iter().take(hashes).all(|c| *c == '#'))
    {
        end += 1;
    }
    Some((end + 1 + hashes).min(chars.len()))
}

/// Offset just past a string/comment/raw/char literal opening at
/// `idx`, or `None` when `chars[idx]` opens nothing skippable. Byte
/// and C raw strings (`br"..."`, `cr#"..."#`) skip whole: a quote
/// inside one must never desynchronize the scan and hide (or invent)
/// a later occurrence.
fn custody_trivia_end(chars: &[char], idx: usize) -> Option<usize> {
    let char = chars[idx];
    if char == '"' {
        return Some(custody_parse_literal(chars, idx).1);
    }
    if char == '/' && idx + 1 < chars.len() && chars[idx + 1] == '/' {
        let mut end = idx;
        while end < chars.len() && chars[end] != '\n' {
            end += 1;
        }
        return Some(end);
    }
    if char == '/' && idx + 1 < chars.len() && chars[idx + 1] == '*' {
        let mut depth = 1;
        let mut end = idx + 2;
        while end < chars.len() && depth > 0 {
            if chars[end] == '/' && end + 1 < chars.len() && chars[end + 1] == '*' {
                depth += 1;
                end += 1;
            } else if chars[end] == '*' && end + 1 < chars.len() && chars[end + 1] == '/' {
                depth -= 1;
                end += 1;
            }
            end += 1;
        }
        return Some(end);
    }
    if char == '\'' && custody_is_char_literal(chars, idx) {
        let mut end = idx + 1;
        if chars[end] == '\\' {
            end += 1;
        }
        return Some(end + 2);
    }
    let bare = idx == 0 || (!chars[idx - 1].is_alphanumeric() && chars[idx - 1] != '_');
    if char == 'r'
        && bare
        && idx + 1 < chars.len()
        && (chars[idx + 1] == '"' || chars[idx + 1] == '#')
    {
        return custody_raw_string_end(chars, idx);
    }
    if (char == 'b' || char == 'c')
        && bare
        && idx + 2 < chars.len()
        && chars[idx + 1] == 'r'
        && (chars[idx + 2] == '"' || chars[idx + 2] == '#')
    {
        return custody_raw_string_end(chars, idx + 1);
    }
    None
}

/// Parse a `"` literal at `chars[idx]`, decoding `\"` and `\\`.
/// Returns (value, offset just past the closing quote).
fn custody_parse_literal(chars: &[char], idx: usize) -> (String, usize) {
    let mut lit = String::new();
    let mut i = idx + 1;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() {
            lit.push(chars[i + 1]);
            i += 2;
        } else if chars[i] == '"' {
            return (lit, i + 1);
        } else {
            lit.push(chars[i]);
            i += 1;
        }
    }
    (lit, i)
}

/// Programs known to never be sleepers, by basename (fix11
/// fail-closed rule). A spawn is `Other` (needs no guard) ONLY when
/// its program is an inline plain (non-raw, non-byte) string literal
/// whose basename is on this list. Everything else — sleep/sh in any
/// spelling, `env`, variables, calls, `format!`, every identifier or
/// const, raw/byte strings — must carry a guard marker or sit on the
/// exemption list. Deliberately NOT listed: `unshare` (wraps `sleep`,
/// proven in-tree), `cat` (blocks = long-lived), `cp`/`truncate`
/// (only waited uses exist; a bare spawn must be explicit), and any
/// fixture-only nonsense name (same reason).
const CUSTODY_ALLOWLIST: [&str; 3] = [
    // C compilers: every use in the scanned files terminates in
    // `.status()` (verified per line); no `Child` persists.
    "cc", "gcc", // Exits immediately by definition.
    "true",
];

/// Basename of a program value: after the last `/`, first
/// whitespace-delimited token.
fn custody_basename(value: &str) -> &str {
    let base = value.rsplit('/').next().unwrap_or(value);
    base.split_whitespace().next().unwrap_or(base)
}

/// The function whose body holds the 1-based `line`: the nearest line
/// above that opens a function at a smaller indentation. Text at
/// column zero that opens none (embedded C) is skipped.
fn custody_enclosing_fn(source: &str, line: usize) -> String {
    let lines: Vec<&str> = source.lines().collect();
    let mut inner = usize::MAX;
    for text in lines[..line].iter().rev() {
        let code = text.trim_start();
        let indent = text.len() - code.len();
        if code.is_empty() || indent >= inner {
            continue;
        }
        if let Some(name) = crate::test_support::fn_prefix::fn_def_name(text) {
            return name;
        }
        if indent == 0 {
            continue;
        }
        // A signature's own continuation lines share its indentation.
        inner = if code.starts_with([')', '{']) || code.starts_with("where") {
            indent + 1
        } else {
            indent
        };
    }
    panic!("no function encloses line {line}");
}

/// Every occurrence is blessed by exactly one row and every row by
/// exactly one occurrence, keyed by (file, enclosing fn, token).
fn custody_rows_cover_exactly(
    what: &str,
    files: &[(&str, &str)],
    occs: &[(String, usize, usize, String)],
    rows: &[(&str, &str, &str, &str)],
) {
    let mut found: std::collections::BTreeMap<(&str, String, &str), Vec<String>> =
        std::collections::BTreeMap::new();
    for (name, line, col, token) in occs {
        let source = files
            .iter()
            .find(|(file, _)| file == name)
            .expect("occurrences come from the scanned files")
            .1;
        found
            .entry((name, custody_enclosing_fn(source, *line), token))
            .or_default()
            .push(format!("{name}:{line}:{col}"));
    }
    for (file, token, enclosing, why) in rows {
        let key = (*file, (*enclosing).to_string(), *token);
        let sites = found
            .get_mut(&key)
            .filter(|sites| !sites.is_empty())
            .unwrap_or_else(|| {
                panic!(
                    "exemption {file} {enclosing} ({token:?}) matches no {what} occurrence — drop or fix the row ({why})"
                )
            });
        sites.pop();
    }
    for ((_, enclosing, token), sites) in &found {
        assert!(
            sites.is_empty(),
            "{sites:?}: {what} ({token:?}) in {enclosing} has no row — wrap it in a guard or fix the exemption rows"
        );
    }
}

/// The row check refuses a second occurrence in one function, a
/// retargeted row and a stale row.
#[test]
fn custody_rows_refuse_unlisted_retargeted_and_stale_sites() {
    let source = "impl Host {\n    fn outer(\n        &self,\n    ) {\n        fn nested() {\n            spawn();\n        }\n        spawn();\n    }\n}\n";
    assert_eq!(custody_enclosing_fn(source, 6), "nested");
    assert_eq!(custody_enclosing_fn(source, 8), "outer");
    let files = [("a.rs", source)];
    let site = |line: usize| ("a.rs".to_string(), line, 9, "t".to_string());
    let refused = |occs: Vec<(String, usize, usize, String)>, row: &'static str| {
        std::panic::catch_unwind(move || {
            custody_rows_cover_exactly("spawn", &files, &occs, &[("a.rs", "t", row, "why")]);
        })
        .is_err()
    };
    assert!(!refused(vec![site(8)], "outer"));
    assert!(refused(vec![site(8), site(8)], "outer"), "second site");
    assert!(refused(vec![site(8)], "nested"), "retargeted row");
    assert!(refused(vec![], "outer"), "stale row");
}
