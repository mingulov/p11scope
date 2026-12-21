
fn keyops_lenient_word_stream(text: &str) -> String {
    // Inline text-segment transform: destructive steps for PLAIN
    // TEXT ONLY (the file lexer keeps code out). Reference labels
    // and ref-def lines are file-level and live in
    // keyops_lenient_process_text, not here. Needle sources are
    // pre-normalized strict rows (no links/defs), so needles are
    // unaffected.
    let text = keyops_join_markup(&keyops_strip_tags(&keyops_strip_link_dests(text, &[])));
    keyops_fold_lenient_text(&text)
}
// LENIENT-NORMALIZER-END

fn keyops_normalize_row_lenient(sent: &str) -> String {
    // Lenient row needle (fix17): the RAW claim sentence through
    // structure-stripping, then the file pipeline. Code spans
    // keep their visible words, so exact-raw reintroductions
    // match; structure never leaks in.
    keyops_lenient_process_text(&keyops_strip_structure(sent, 0, "", false))
}

fn keyops_is_lenient_anchor_line(line: &str) -> bool {
    // Full-line empty anchors are invisible metadata (strict skips
    // the `<a id="...">` shape; `<a name="...">` occurs once in
    // known-limitations): skipped before refusal scanning so quoted
    // anchor attributes never refuse the pristine tree. Any
    // full-line empty anchor renders zero-width, so the wider rule
    // is safe.
    let t = line.trim();
    if !t.starts_with("<a ") || !t.ends_with("></a>") {
        return false;
    }
    let mid = &t["<a ".len()..t.len() - "></a>".len()];
    !mid.contains('<') && !mid.contains('>')
}

struct KeyopsLenientSeg {
    code: bool,
    fence: bool,
    start_lineno: usize,
    text: String,
}

fn keyops_parse_refdef_line(line: &str) -> Option<String> {
    // Full link-definition validity (fix17): `[id]:` prefix plus a
    // well-formed body (angle `<...>` or non-space dest, optional
    // `"..."`/`'...'`/`(...)` title, end of line). Conservative
    // toward INVALID (kept as visible text -- never deletes); no
    // escape processing. Invalid defs render as literal paragraphs
    // (strict drops all prefix shapes -- frozen limitation, spans
    // only).
    if !keyops_is_refdef_line(line) {
        return None;
    }
    let chars: Vec<char> = line.chars().collect();
    let mut j = 1;
    while j < chars.len() && chars[j] != ']' {
        j += 1;
    }
    let label: String = chars[1..j].iter().collect();
    let label = keyops_normalize_ref_label(&label);
    let body: String = chars[j + 2..].iter().collect();
    let body = body.trim_matches(|c| {
        c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\x0c' || c == '\x0b'
    });
    if body.is_empty() {
        return None;
    }
    for c in body.chars() {
        if (c < '\u{20}' && c != '\t') || c == '\u{7f}' {
            return None;
        }
    }
    let rest = if let Some(stripped) = body.strip_prefix('<') {
        let k = stripped.find('>')?;
        if k == 0 {
            return None;
        }
        stripped[k + 1..].trim_matches(|c| c == ' ' || c == '\t')
    } else {
        let end = body
            .find(|c: char| c.is_whitespace() || c == '\x0b')
            .unwrap_or(body.len());
        body[end..].trim_matches(|c| c == ' ' || c == '\t')
    };
    if rest.is_empty() {
        return Some(label);
    }
    let tail = rest
        .strip_prefix('"')
        .and_then(|quoted| {
            quoted
                .find('"')
                .map(|k| quoted[k + 1..].trim_matches(|c| c == ' ' || c == '\t'))
        })
        .or_else(|| {
            rest.strip_prefix('\'').and_then(|quoted| {
                quoted
                    .find('\'')
                    .map(|k| quoted[k + 1..].trim_matches(|c| c == ' ' || c == '\t'))
            })
        })
        .or_else(|| {
            rest.strip_prefix('(').and_then(|inner| {
                inner.find(')').and_then(|k| {
                    (!inner[..k].contains('('))
                        .then(|| inner[k + 1..].trim_matches(|c| c == ' ' || c == '\t'))
                })
            })
        })?;
    if tail.is_empty() { Some(label) } else { None }
}

fn keyops_split_code_spans_stateful(
    text: &str,
    open_len: Option<usize>,
) -> (Vec<(bool, String)>, Option<usize>) {
    // Strict split_code_spans rules with carried open state
    // (fix18): code spans may continue across lines (CommonMark).
    // Unclosed content is code; fence/blank callers reset the
    // state. Delimiter runs are their own text parts (byte-
    // complete segments; the markup join erases them, so folded
    // streams are unchanged); foreign runs stay literal code
    // content. The strict per-line splitter is untouched.
    let chars: Vec<char> = text.chars().collect();
    let mut segs: Vec<(bool, String)> = Vec::new();
    let mut cur = String::new();
    let flush = |cur: &mut String, segs: &mut Vec<(bool, String)>, code: bool| {
        if !cur.is_empty() {
            segs.push((code, std::mem::take(cur)));
        }
    };
    let mut i = 0;
    let mut in_code = open_len.is_some();
    let mut olen = open_len.unwrap_or(0);
    while i < chars.len() {
        if chars[i] == '`' {
            let mut j = i;
            while j < chars.len() && chars[j] == '`' {
                j += 1;
            }
            let run: String = chars[i..j].iter().collect();
            if !in_code {
                flush(&mut cur, &mut segs, false);
                segs.push((false, run));
                in_code = true;
                olen = j - i;
            } else if j - i == olen {
                flush(&mut cur, &mut segs, true);
                segs.push((false, run));
                in_code = false;
            } else {
                cur.push_str(&run);
            }
            i = j;
        } else {
            cur.push(chars[i]);
            i += 1;
        }
    }
    if in_code {
        flush(&mut cur, &mut segs, true);
        (segs, Some(olen))
    } else {
        flush(&mut cur, &mut segs, false);
        (segs, None)
    }
}

fn keyops_find_clean_block_close(lines: &[&str], idx: usize) -> Option<usize> {
    // Clean HTML block comment (block rule): line IDX must start
    // with `<!--` (column 0). Returns the close line index, or
    // None when no clean block opens here (mid-line close on the
    // open line, nested markers, or unterminated -- all kept
    // visible; the scan refuses). Clean means: open line with no
    // mid-line `-->`, middle lines with no markers at all, close
    // line ending with the only `-->` and no `<!--`. Byte ops
    // are exactly equivalent to the mirror's char ops here (all
    // comparisons are relative to ASCII marker spans).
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

fn keyops_fence_run_len(t: &str, ch: char) -> usize {
    let b = ch as u8;
    t.as_bytes().iter().take_while(|c| **c == b).count()
}

fn keyops_is_canonical_opener(t: &str) -> bool {
    // Canonical opening fence: run of 3+ backticks/tildes plus
    // an optional single info word (trailing spaces/tabs
    // aside). Anything else fence-looking while closed
    // refuses.
    let ch = t.chars().next().unwrap_or(' ');
    let rest = t[keyops_fence_run_len(t, ch)..].trim_matches([' ', '\t']);
    rest.is_empty() || (!rest.contains(' ') && !rest.contains('\t'))
}

fn keyops_is_canonical_closer(t: &str, ch: char, n: usize) -> bool {
    // Canonical closing fence: same char, EXACTLY the opening
    // length, nothing after (trailing spaces/tabs aside).
    // Longer, shorter, mixed-char and trailing-text forms
    // refuse (fail closed, stricter than CommonMark).
    if keyops_fence_run_len(t, ch) != n {
        return false;
    }
    t[n..].trim_matches([' ', '\t']).is_empty()
}

/// Shared canonical-fence state machine. BOTH
/// `keyops_lex_lenient_file` and `keyops_file_stream` drive
/// fence handling through `keyops_fence_step` +
/// `keyops_fence_finish` (enforced by
/// `keyops_both_streams_share_fence_routine`), so the two
/// granularities cannot diverge on validation, state, or
/// attribution.
struct KeyopsFenceTracker {
    open: Option<(char, usize, usize)>,
    offense: Option<usize>,
}

enum KeyopsFenceLine {
    Prose,
    Content,
    Marker,
    Malformed,
}

fn keyops_fence_step(
    tracker: &mut KeyopsFenceTracker,
    trim_line: &str,
    lineno: usize,
) -> KeyopsFenceLine {
    let t = trim_line;
    if !(t.starts_with("```") || t.starts_with("~~~")) {
        return if tracker.open.is_some() {
            KeyopsFenceLine::Content
        } else {
            KeyopsFenceLine::Prose
        };
    }
    match tracker.open {
        None => {
            if keyops_is_canonical_opener(t) {
                let ch = t.chars().next().unwrap_or('`');
                tracker.open = Some((ch, keyops_fence_run_len(t, ch), lineno));
                KeyopsFenceLine::Marker
            } else {
                if tracker.offense.is_none() {
                    tracker.offense = Some(lineno);
                }
                KeyopsFenceLine::Malformed
            }
        }
        Some((ch, n, _)) => {
            if keyops_is_canonical_closer(t, ch, n) {
                tracker.open = None;
                KeyopsFenceLine::Marker
            } else {
                if tracker.offense.is_none() {
                    tracker.offense = Some(lineno);
                }
                KeyopsFenceLine::Malformed
            }
        }
    }
}

fn keyops_fence_finish(tracker: &KeyopsFenceTracker) -> Option<usize> {
    // A recorded malformation wins (it names the line to fix);
    // otherwise an unclosed fence attributes to its opener.
    if let Some(l) = tracker.offense {
        return Some(l);
    }
    tracker.open.map(|(_, _, oline)| oline)
}

fn keyops_lex_lenient_file(text: &str) -> (Vec<String>, Vec<KeyopsLenientSeg>, Option<usize>) {
    // Single-pass lexer (block rule): fences (strict rule:
    // trim-start ``` or ~~~ shared routine; markers and
    // content KEPT), clean HTML block comments (a line starting with
    // `<!--` through the first line ending with `-->` --
    // dropped; anything else kept visible), code spans with
    // state CARRIED across lines (CommonMark; strict run rules;
    // unclosed runs are code), refdef lines (validated, labels
    // collected, lines KEPT as text -- never dropped). Fences
    // use explicit (char, length, open-line) state: fence lines
    // are KEPT (canonical markers as raw text, non-closers
    // inside as fence content); non-canonical forms record the
    // first fence offense (unclosed-at-EOF attributes to the
    // opener only when nothing else was recorded). Fences,
    // blank lines and dropped blocks reset span state and break
    // contiguity; refdefs and blocks are skipped while a span
    // is open. Concatenated segments equal the input minus
    // clean-block lines, byte for byte.
    let mut defs = Vec::new();
    let mut segments: Vec<KeyopsLenientSeg> = Vec::new();
    // Text accumulates as PIECES (mirror: a list): even empty
    // pieces mark the buffer active, so a newline joins rather
    // than flushing a lone break.
    let mut tbuf: Vec<String> = Vec::new();
    let mut tline = 1usize;
    let flush_text =
        |tbuf: &mut Vec<String>, segments: &mut Vec<KeyopsLenientSeg>, tline: usize| {
            if !tbuf.is_empty() {
                segments.push(KeyopsLenientSeg {
                    code: false,
                    fence: false,
                    start_lineno: tline,
                    text: std::mem::take(tbuf).join(""),
                });
            }
        };
    let mut fence_tracker = KeyopsFenceTracker {
        open: None,
        offense: None,
    };
    let mut open_len: Option<usize> = None;
    let trailing_nl = text.ends_with('\n');
    let lines: Vec<&str> = text.split('\n').collect();
    let mut idx = 0;
    while idx < lines.len() {
        let raw = lines[idx];
        let lineno = idx + 1;
        let nl = if idx + 1 < lines.len() || trailing_nl {
            "\n"
        } else {
            ""
        };
        let t = raw.trim_start();
        match keyops_fence_step(&mut fence_tracker, t, lineno) {
            KeyopsFenceLine::Marker => {
                open_len = None;
                flush_text(&mut tbuf, &mut segments, tline);
                segments.push(KeyopsLenientSeg {
                    code: false,
                    fence: false,
                    start_lineno: lineno,
                    text: format!("{raw}{nl}"),
                });
                idx += 1;
                continue;
            }
            KeyopsFenceLine::Malformed => {
                open_len = None;
                flush_text(&mut tbuf, &mut segments, tline);
                // Malformed lines never toggle, so post-step
                // openness is the true region: content inside,
                // text outside.
                let in_fence = fence_tracker.open.is_some();
                segments.push(KeyopsLenientSeg {
                    code: in_fence,
                    fence: in_fence,
                    start_lineno: lineno,
                    text: format!("{raw}{nl}"),
                });
                idx += 1;
                continue;
            }
            KeyopsFenceLine::Content => {
                flush_text(&mut tbuf, &mut segments, tline);
                if !raw.is_empty() || !nl.is_empty() {
                    segments.push(KeyopsLenientSeg {
                        code: true,
                        fence: true,
                        start_lineno: lineno,
                        text: format!("{raw}{nl}"),
                    });
                }
                idx += 1;
                continue;
            }
            KeyopsFenceLine::Prose => {}
        }
        if open_len.is_none()
            && let Some(close) = keyops_find_clean_block_close(&lines, idx)
        {
            flush_text(&mut tbuf, &mut segments, tline);
            idx = close + 1;
            continue;
        }
        if raw.trim().is_empty() {
            open_len = None;
            flush_text(&mut tbuf, &mut segments, tline);
            if !raw.is_empty() || !nl.is_empty() {
                tline = lineno;
                tbuf.push(format!("{raw}{nl}"));
                flush_text(&mut tbuf, &mut segments, tline);
            }
            idx += 1;
            continue;
        }
        let line = raw;
        if open_len.is_none()
            && let Some(label) = keyops_parse_refdef_line(line)
        {
            defs.push(label);
        }
        let (segs, next_open) = keyops_split_code_spans_stateful(line, open_len);
        open_len = next_open;
        for (is_code, part) in &segs {
            if *is_code {
                flush_text(&mut tbuf, &mut segments, tline);
                segments.push(KeyopsLenientSeg {
                    code: true,
                    fence: false,
                    start_lineno: lineno,
                    text: part.clone(),
                });
                continue;
            }
            if tbuf.is_empty() {
                tline = lineno;
            }
            tbuf.push(part.clone());
        }
        if !nl.is_empty() {
            if tbuf.is_empty() {
                tline = lineno;
                tbuf.push(nl.to_string());
                flush_text(&mut tbuf, &mut segments, tline);
            } else {
                tbuf.push(nl.to_string());
            }
        }
        idx += 1;
    }
    let fence_offense = keyops_fence_finish(&fence_tracker);
    flush_text(&mut tbuf, &mut segments, tline);
    (defs, segments, fence_offense)
}

fn keyops_lenient_process_text(text: &str) -> String {
    // Whole-file lenient stream (fix17): lex once; text segments
    // take dests, defined labels, tags, markup (raw, unfolded);
    // code joins fully raw; ONE fold over the concatenation
    // (rendering-faithful: `a`b`c` stays one word, literal code
    // contents fold instead of deleting).
    let (defs, segments, _) = keyops_lex_lenient_file(text);
    let mut out = String::new();
    for seg in &segments {
        if seg.code {
            // Code joins fully raw: literal contents fold to
            // words; nothing is deleted (Devin fix17 #2).
            out.push_str(&seg.text);
        } else {
            let s = keyops_strip_link_dests(&seg.text, &defs);
            let s = keyops_strip_ref_labels(&s, &defs);
            let s = keyops_join_markup(&keyops_strip_tags(&s));
            out.push_str(&s);
        }
    }
    keyops_fold_lenient_text(&out)
}

fn keyops_scan_refusal_dest_close(chars: &[char], open: usize) -> Option<usize> {
    // Escape/angle/quote-aware destination close (fix17, refusal
    // ONLY): from `(`: skip `\x` escapes, `<...>` angle spans and
    // quoted spans; depth-count the rest. The matching `)`, or
    // None when undelimitable (fail closed).
    let mut depth = 0usize;
    let mut j = open;
    while j < chars.len() {
        let c = chars[j];
        if c == '\\' {
            j += 2;
            continue;
        }
        if c == '<' {
            let mut k = j + 1;
            while k < chars.len() && chars[k] != '>' {
                k += 1;
            }
            if k >= chars.len() {
                return None;
            }
            j = k + 1;
            continue;
        }
        if c == '"' || c == '\'' {
            let mut k = j + 1;
            while k < chars.len() && chars[k] != c {
                k += 1;
            }
            if k >= chars.len() {
                return None;
            }
            j = k + 1;
            continue;
        }
        if c == '(' {
            depth += 1;
        } else if c == ')' {
            depth -= 1;
            if depth == 0 {
                return Some(j);
            }
        }
        j += 1;
    }
    None
}

fn keyops_scan_refusal_tag_close(chars: &[char], open: usize) -> Option<usize> {
    // First `>` anywhere after `<` (fix17, refusal ONLY):
    // multi-line tags are refusal-scanned even though stripping
    // stays same-line. The index, or None.
    let mut j = open + 1;
    while j < chars.len() && chars[j] != '>' {
        j += 1;
    }
    if j < chars.len() { Some(j) } else { None }
}

fn keyops_lenient_refusal_scan_seg(
    seg: &str,
    base_lineno: usize,
    defs: &[String],
) -> Option<(String, usize)> {
    // Refusal scan over ONE text segment (fix17): `](` considered
    // only when pair-anchored and not a defined-label close (same
    // fire rule as the strip); then the smart close (undelimitable
    // refuses); tag-shaped `<` uses the multi-line close (quote
    // inside refuses; unclosed folds); anchor-only lines are
    // skipped (zero-width anywhere); any `<!--`/`-->` marker
    // refuses (block rule: clean blocks never reach segments).
    // (kind, file line) for the first offense, else None.
    let chars: Vec<char> = seg.chars().collect();
    let mut lineno = base_lineno;
    let mut i = 0;
    while i < chars.len() {
        if i == 0 || chars[i - 1] == '\n' {
            let mut j = i;
            while j < chars.len() && chars[j] != '\n' {
                j += 1;
            }
            let line: String = chars[i..j].iter().collect();
            if keyops_is_lenient_anchor_line(&line) {
                i = j;
                continue;
            }
        }
        if chars[i] == ']'
            && chars.get(i + 1) == Some(&'(')
            && keyops_link_open_at(&chars, i).is_some()
            && !keyops_is_defined_label_close(&chars, i, defs)
        {
            match keyops_scan_refusal_dest_close(&chars, i + 1) {
                None => return Some(("link".to_string(), lineno)),
                Some(j) => {
                    if chars[i + 2..j]
                        .iter()
                        .any(|c| *c == '\\' || *c == '<' || *c == '>' || *c == '"' || *c == '\'')
                    {
                        return Some(("link".to_string(), lineno));
                    }
                    lineno += chars[i..=j].iter().filter(|c| **c == '\n').count();
                    i = j + 1;
                    continue;
                }
            }
        }
        if keyops_is_known_tag_at(&chars, i)
            && let Some(j) = keyops_scan_refusal_tag_close(&chars, i)
        {
            if chars[i + 1..j].iter().any(|c| *c == '"' || *c == '\'') {
                return Some(("tag".to_string(), lineno));
            }
            lineno += chars[i..=j].iter().filter(|c| **c == '\n').count();
            i = j + 1;
            continue;
        }
        // Block rule: the lexer drops only clean line-blocks, so
        // any marker reaching a segment is inline, stray, nested
        // or unterminated -- refuse, never strip.
        if chars[i..].starts_with(&['<', '!', '-', '-']) || chars[i..].starts_with(&['-', '-', '>'])
        {
            return Some(("comment".to_string(), lineno));
        }
        if chars[i] == '\n' {
            lineno += 1;
        }
        i += 1;
    }
    None
}

fn keyops_lenient_refusal_scan_code_seg(seg: &str, base_lineno: usize) -> Option<(String, usize)> {
    // Marker scan over ONE code-span segment (block rule):
    // `<!--`/`-->` inside a code span refuse (fail closed);
    // link/tag shapes in code never refuse. Code segments are
    // single-line (spans split per line).
    for (i, _) in seg.char_indices() {
        if seg[i..].starts_with("<!--") || seg[i..].starts_with("-->") {
            return Some(("comment".to_string(), base_lineno));
        }
    }
    None
}

fn keyops_lenient_refusal_scan(text: &str) -> Option<(String, usize)> {
    // Fail-closed pre-pass (block rule + canonical fences):
    // lex the file, scan segments in file order (fence content
    // exempt; code spans for markers only; text for links, tags
    // and markers), combined with the lexer's fence offense by
    // least line (fence wins ties -- its run is leftmost on its
    // line). (kind, 1-based file line) or None.
    let (defs, segments, fence_offense) = keyops_lex_lenient_file(text);
    for seg in &segments {
        if seg.fence {
            continue;
        }
        let hit = if seg.code {
            keyops_lenient_refusal_scan_code_seg(&seg.text, seg.start_lineno)
        } else {
            keyops_lenient_refusal_scan_seg(&seg.text, seg.start_lineno, &defs)
        };
        if let Some((kind, line)) = hit {
            if let Some(fline) = fence_offense
                && fline <= line
            {
                return Some(("fence".to_string(), fline));
            }
            return Some((kind, line));
        }
    }
    fence_offense.map(|l| ("fence".to_string(), l))
}

fn keyops_is_ref_def_line(line: &str) -> bool {
    if !line.starts_with('[') || line.starts_with("[^") {
        return false;
    }
    let chars: Vec<char> = line.chars().collect();
    let mut j = 1;
    while j < chars.len() && chars[j] != ']' {
        j += 1;
    }
    j < chars.len() && j > 1 && chars.get(j + 1) == Some(&':')
}
fn keyops_release_span_lines(text: &str, heading: Option<&str>, rel: &str) -> Vec<(usize, String)> {
    let lines: Vec<&str> = text.lines().collect();
    let Some(want) = heading else {
        return lines
            .iter()
            .enumerate()
            .map(|(i, l)| (i + 1, (*l).to_string()))
            .collect();
    };
    let Some(start) = lines.iter().position(|l| l.trim() == want) else {
        panic!("release span missing: {rel} {want}");
    };
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate().skip(start) {
        if i > start && line.starts_with("## ") {
            break;
        }
        out.push((i + 1, (*line).to_string()));
    }
    out
}
/// Resolve the 0.8.0 CHANGELOG span heading in either its
/// pre-release (`## [0.8.0] - UNRELEASED`) or released
/// (`## [0.8.0] - <date>`) form. UNRELEASED wins when both are
/// present (never, in practice). Fails closed with the usual
/// span-missing panic when no 0.8.0 heading exists, so finalise
/// (which dates the heading) never silently unpins the span.
fn keyops_resolve_changelog_heading(text: &str, rel: &str, version: &str) -> String {
    let unreleased = format!("## [{version}] - UNRELEASED");
    let prefix = format!("## [{version}] - ");
    for line in text.lines() {
        if line.trim() == unreleased {
            return unreleased;
        }
    }
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with(&prefix) && trimmed.len() > prefix.len() {
            return trimmed.to_string();
        }
    }
    panic!("release span missing: {rel} {unreleased}");
}

fn keyops_read_text(path: &std::path::Path, rel: &str) -> String {
    let bytes =
        fs::read(path).unwrap_or_else(|error| panic!("reading {}: {error}", path.display()));
    std::str::from_utf8(&bytes)
        .unwrap_or_else(|_| panic!("REFUSAL kind=DECODE file={rel}"))
        .to_string()
}

fn keyops_stream_selected_lines(selected: Vec<(usize, String)>, rel: &str, strict: bool) -> String {
    let mut parts = Vec::new();
    let mut fence_tracker = KeyopsFenceTracker {
        open: None,
        offense: None,
    };
    let mut in_comment = false;
    for (lineno, line) in selected {
        if line.trim().is_empty() {
            continue;
        }
        if in_comment {
            let tail = line.split_once("-->").map(|(_, tail)| tail);
            if let Some(tail) = tail {
                in_comment = false;
                if !tail.trim().is_empty() {
                    parts.push(keyops_process_line(tail, lineno, rel, strict));
                }
            }
            continue;
        }
        let t = line.trim_start();
        match keyops_fence_step(&mut fence_tracker, t, lineno) {
            KeyopsFenceLine::Malformed => {
                panic!("REFUSAL kind=NONCANONICAL_FENCE file={rel} line={lineno}");
            }
            KeyopsFenceLine::Marker => {
                // Fence markers are checked as text (never
                // dropped).
                parts.push(line.trim().to_string());
                continue;
            }
            KeyopsFenceLine::Content => {
                parts.push(keyops_process_fence_line(&line, lineno, rel));
                continue;
            }
            KeyopsFenceLine::Prose => {}
        }
        if keyops_is_anchor_line(&line) {
            continue;
        }
        if t.starts_with("<!--") {
            if let Some((_, tail)) = line.split_once("-->") {
                if !tail.trim().is_empty() {
                    parts.push(keyops_process_line(tail, lineno, rel, strict));
                }
            } else {
                in_comment = true;
            }
            continue;
        }
        if keyops_is_ref_def_line(&line) {
            continue;
        }
        if keyops_is_hrule_line(&line) {
            continue;
        }
        parts.push(keyops_process_line(&line, lineno, rel, strict));
    }
    if let Some(oline) = keyops_fence_finish(&fence_tracker) {
        // Fail-fast above means finish() here can only report an
        // unclosed opener (never a recorded malformation).
        panic!("REFUSAL kind=UNTERMINATED_FENCE file={rel} line={oline}");
    }
    if in_comment {
        panic!("REFUSAL kind=UNTERMINATED_COMMENT file={rel}");
    }
    keyops_normalize_tail(&keyops_reduce_links_stream(&parts.join(" ")))
}

fn keyops_file_stream(path: &std::path::Path, rel: &str, heading: Option<&str>) -> String {
    let text = keyops_read_text(path, rel);
    keyops_stream_selected_lines(keyops_release_span_lines(&text, heading, rel), rel, true)
}

/// Folded word stream for the 0.8.0 forbidden check: lowercase,
/// markdown markup stripped (`*`, `_`, `` ` ``, `>`), links already
/// reduced to text by the stream, every other punctuation mark and
/// hyphen/dash turned into a space, whitespace collapsed. Applied
/// to the non-strict stream output and, identically, to the
/// needles, so emphasis, quotes, commas and hyphen variants of a
/// banned phrase still match. Underscore is removed (not spaced)
/// so identifiers never fold into word phrases.
fn keyops_normalize_080_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_alphanumeric() {
            for l in c.to_lowercase() {
                out.push(l);
            }
        } else if c.is_whitespace() {
            out.push(' ');
        } else if c == '*' || c == '_' || c == '`' || c == '>' {
            continue;
        } else {
            out.push(' ');
        }
    }
    keyops_collapse(&out)
}

/// Lines of the live known-limitations surface: the file head
/// plus the first (newest) `## Known limitations in ...` release
/// section, ending before the next older release section (or EOF
/// when only one section exists). No version is hard-coded: the
/// newest section is current by position. Fails closed when no
/// release section exists. Frozen older sections stay out.
fn keyops_kl_current_span_lines(text: &str, rel: &str) -> Vec<(usize, String)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut starts = lines
        .iter()
        .enumerate()
        .filter(|(_, l)| l.starts_with("## Known limitations in "))
        .map(|(i, _)| i);
    let Some(_first) = starts.next() else {
        panic!("release span missing: {rel} ## Known limitations in ...");
    };
    let end = starts.next().unwrap_or(lines.len());
    lines
        .iter()
        .enumerate()
        .take(end)
        .map(|(i, l)| (i + 1, (*l).to_string()))
        .collect()
}

fn keyops_file_stream_nonstrict(
    path: &std::path::Path,
    rel: &str,
    heading: Option<&str>,
) -> String {
    let text = keyops_read_text(path, rel);
    keyops_stream_selected_lines(keyops_release_span_lines(&text, heading, rel), rel, false)
}

fn keyops_file_stream_kl_current(path: &std::path::Path, rel: &str) -> String {
    let text = keyops_read_text(path, rel);
    // Non-strict line processing: the live surface legitimately
    // uses emphasis and code spans, which strict refusal detection
    // rejects. The folded leg catches markup variants.
    keyops_stream_selected_lines(keyops_kl_current_span_lines(&text, rel), rel, false)
}

fn keyops_file_stream_lenient(path: &std::path::Path, rel: &str) -> String {
    let bytes =
        fs::read(path).unwrap_or_else(|error| panic!("reading {}: {error}", path.display()));
    let text = std::str::from_utf8(&bytes).unwrap_or_else(|_| {
        keyops_fail(
            None,
            Some("refusal-decode"),
            format!("REFUSAL kind=DECODE file={rel}"),
        )
    });
    if let Some((form, lineno)) = keyops_lenient_refusal_scan(text) {
        let (kind, what) = if form == "link" {
            (
                "refusal-lenient-link",
                "link destination or title contains an escape, angle bracket, or quote, or cannot be delimited",
            )
        } else if form == "tag" {
            ("refusal-lenient-tag", "HTML tag contains a quote character")
        } else if form == "comment" {
            (
                "refusal-lenient-comment",
                "HTML comment marker outside a line-block comment",
            )
        } else {
            (
                "refusal-lenient-fence",
                "non-canonical fence line (openers need fence chars plus one info word; closers need the same chars and length only)",
            )
        };
        keyops_fail(
            Some(&format!("{rel}:{lineno}")),
            Some(kind),
            format!(
                "row={rel}:{lineno} (lenient refusal: {what} on {rel}:{lineno}; simplify the markup)"
            ),
        )
    }
    keyops_lenient_process_text(text)
}
