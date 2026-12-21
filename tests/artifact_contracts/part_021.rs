
/// Fixed typographic fold table for the lenient word
/// stream (fix14; generated from the mirror's TYPO_TABLE
/// single source; sorted by codepoint for binary search).
const TYPO_FOLD: &[(char, char)] = &[
    ('\u{a0}', ' '),
    ('\u{2bc}', '\''),
    ('\u{1680}', ' '),
    ('\u{2000}', ' '),
    ('\u{2001}', ' '),
    ('\u{2002}', ' '),
    ('\u{2003}', ' '),
    ('\u{2004}', ' '),
    ('\u{2005}', ' '),
    ('\u{2006}', ' '),
    ('\u{2007}', ' '),
    ('\u{2008}', ' '),
    ('\u{2009}', ' '),
    ('\u{200a}', ' '),
    ('\u{2010}', '-'),
    ('\u{2011}', '-'),
    ('\u{2012}', '-'),
    ('\u{2013}', '-'),
    ('\u{2014}', '-'),
    ('\u{2015}', '-'),
    ('\u{2018}', '\''),
    ('\u{2019}', '\''),
    ('\u{201a}', '\''),
    ('\u{201b}', '\''),
    ('\u{201c}', '\''),
    ('\u{201d}', '\''),
    ('\u{201e}', '\''),
    ('\u{201f}', '\''),
    ('\u{2028}', ' '),
    ('\u{2029}', ' '),
    ('\u{202f}', ' '),
    ('\u{2032}', '\''),
    ('\u{205f}', ' '),
    ('\u{2212}', '-'),
    ('\u{3000}', ' '),
];

fn keyops_collapse(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn keyops_find_line(lines: &[&str], text: &str, start_at: usize) -> Option<usize> {
    lines
        .iter()
        .skip(start_at)
        .position(|line| *line == text)
        .map(|pos| pos + start_at)
}

fn keyops_resolve_scope<'a>(
    lines: &'a [&'a str],
    after: Option<&str>,
    start: &str,
    end: Option<&str>,
    id: &str,
) -> &'a [&'a str] {
    let mut base = 0;
    if let Some(mark) = after {
        base = keyops_find_line(lines, mark, 0).unwrap_or_else(|| {
            keyops_fail(
                Some(id),
                Some("anchor"),
                format!("row={id}: after anchor missing: {mark:?}"),
            )
        }) + 1;
    }
    let s = keyops_find_line(lines, start, base).unwrap_or_else(|| {
        keyops_fail(
            Some(id),
            Some("anchor"),
            format!("row={id}: start anchor missing: {start:?}"),
        )
    });
    let e = match end {
        Some(mark) => keyops_find_line(lines, mark, s + 1).unwrap_or_else(|| {
            keyops_fail(
                Some(id),
                Some("anchor"),
                format!("row={id}: end anchor missing: {mark:?}"),
            )
        }),
        None => lines.len(),
    };
    if e <= s {
        keyops_fail(Some(id), Some("anchor"), format!("row={id}: empty scope"));
    }
    &lines[s..e]
}

fn keyops_push_unit(cur: &mut Vec<&str>, units: &mut Vec<String>) {
    if !cur.is_empty() {
        let norm = keyops_collapse(&cur.join("\n"));
        if !norm.is_empty() {
            units.push(norm);
        }
        cur.clear();
    }
}

fn keyops_extract_units(scope: &[&str]) -> Vec<String> {
    let mut units = Vec::new();
    let mut cur: Vec<&str> = Vec::new();
    let mut mode: Option<char> = None;
    for line in scope {
        if line.trim().is_empty() {
            keyops_push_unit(&mut cur, &mut units);
            mode = None;
        } else if line.starts_with('#') || line.starts_with("<a ") {
            keyops_push_unit(&mut cur, &mut units);
            units.push(keyops_collapse(line));
            mode = None;
        } else if line.starts_with("- ") {
            keyops_push_unit(&mut cur, &mut units);
            cur.push(line);
            mode = Some('b');
        } else {
            if mode != Some('b') && mode != Some('p') {
                mode = Some('p');
            }
            cur.push(line);
        }
    }
    keyops_push_unit(&mut cur, &mut units);
    units
}

fn keyops_ordered_rest(t: &str) -> bool {
    let digits = t.chars().take_while(|c| c.is_ascii_digit()).count();
    if digits == 0 {
        return false;
    }
    let rest = &t[digits..];
    rest.starts_with(". ") || rest.starts_with(") ")
}

fn keyops_is_anchor_line(line: &str) -> bool {
    let t = line.trim();
    if let Some(rest) = t.strip_prefix("<a id=\"")
        && let Some(inner) = rest.strip_suffix("\"></a>")
    {
        return !inner.is_empty()
            && inner
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    }
    false
}

fn keyops_is_hrule_line(line: &str) -> bool {
    let t = line.trim();
    if t.is_empty() {
        return false;
    }
    if t.len() >= 3 && t.chars().all(|c| c == '=') {
        return true;
    }
    let first = t.chars().next().unwrap();
    if first != '-' && first != '*' && first != '_' {
        return false;
    }
    let rest: String = t.chars().filter(|c| !c.is_whitespace()).collect();
    rest.len() >= 3 && rest.chars().all(|c| c == first)
}

fn keyops_is_sep_cell(cell: &str) -> bool {
    let cell = cell.strip_prefix(':').unwrap_or(cell);
    let cell = cell.strip_suffix(':').unwrap_or(cell);
    cell.len() >= 3 && cell.chars().all(|ch| ch == '-')
}

fn keyops_extract_table_rows(scope: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for line in scope {
        if !line.starts_with('|') {
            continue;
        }
        let inner = line.trim().trim_matches('|');
        if !inner.is_empty() && inner.split('|').all(|cell| keyops_is_sep_cell(cell.trim())) {
            continue;
        }
        out.push(keyops_collapse(line));
    }
    out
}

fn keyops_strip_structure(line: &str, lineno: usize, rel: &str, strict: bool) -> String {
    let mut s = line.trim().to_string();
    let mut quote_depth = 0;
    for _ in 0..8 {
        let t = s.trim_start().to_string();
        if t.starts_with("- ") || t.starts_with("* ") || t.starts_with("+ ") {
            s = t[2..].to_string();
            continue;
        }
        if keyops_ordered_rest(&t) {
            let digits = t.chars().take_while(|c| c.is_ascii_digit()).count();
            s = t[digits + 2..].to_string();
            continue;
        }
        if let Some(after) = t.strip_prefix('>') {
            quote_depth += 1;
            if strict && quote_depth > 1 {
                panic!("REFUSAL kind=NESTED_QUOTE file={rel} line={lineno}");
            }
            s = after.to_string();
            continue;
        }
        if t.starts_with('#') {
            let u = t.trim_start_matches('#');
            s = u.strip_prefix(' ').unwrap_or(u).to_string();
            break;
        }
        break;
    }
    if strict {
        let t = s.trim_start().to_string();
        let ordered = keyops_ordered_rest(&t);
        if t.starts_with("- ")
            || t.starts_with("* ")
            || t.starts_with("+ ")
            || ordered
            || t.starts_with('>')
            || t.starts_with('#')
        {
            panic!("REFUSAL kind=NESTING_OVER_CAP file={rel} line={lineno}");
        }
    }
    s.trim().to_string()
}

fn keyops_check_charset(seg: &str, lineno: usize, rel: &str) {
    for ch in seg.chars() {
        if ch == '–' || ch == '—' || ch == '\t' || (' '..='~').contains(&ch) {
            continue;
        }
        panic!(
            "REFUSAL kind=NON_ASCII file={rel} line={lineno} char=U+{:04X}",
            ch as u32
        );
    }
}

fn keyops_has_entity(seg: &str) -> bool {
    let chars: Vec<char> = seg.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '&' {
            let mut j = i + 1;
            if chars.get(j) == Some(&'#') {
                j += 1;
                if chars.get(j) == Some(&'x') || chars.get(j) == Some(&'X') {
                    j += 1;
                    let s = j;
                    while j < chars.len() && chars[j].is_ascii_hexdigit() {
                        j += 1;
                    }
                    if j > s && chars.get(j) == Some(&';') {
                        return true;
                    }
                } else {
                    let s = j;
                    while j < chars.len() && chars[j].is_ascii_digit() {
                        j += 1;
                    }
                    if j > s && chars.get(j) == Some(&';') {
                        return true;
                    }
                }
            } else if j < chars.len() && chars[j].is_ascii_alphabetic() {
                j += 1;
                while j < chars.len() && chars[j].is_ascii_alphanumeric() {
                    j += 1;
                }
                if chars.get(j) == Some(&';') {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn keyops_has_emphasis(seg: &str) -> bool {
    if seg.contains("**") || seg.contains("__") || seg.contains("~~") {
        return true;
    }
    let chars: Vec<char> = seg.chars().collect();
    for (i, &ch) in chars.iter().enumerate() {
        if ch == '*' {
            return true;
        }
        if ch == '_'
            && !(i > 0
                && chars[i - 1].is_ascii_alphanumeric()
                && i + 1 < chars.len()
                && chars[i + 1].is_ascii_alphanumeric())
        {
            return true;
        }
    }
    false
}

fn keyops_detect_refusals(seg: &str, lineno: usize, rel: &str) {
    if seg.contains('<') {
        panic!("REFUSAL kind=HTML_TAG file={rel} line={lineno}");
    }
    if keyops_has_entity(seg) {
        panic!("REFUSAL kind=HTML_ENTITY file={rel} line={lineno}");
    }
    if keyops_has_emphasis(seg) {
        panic!("REFUSAL kind=EMPHASIS file={rel} line={lineno}");
    }
    if seg.contains("[^") {
        panic!("REFUSAL kind=FOOTNOTE file={rel} line={lineno}");
    }
    if seg.contains('|') {
        panic!("REFUSAL kind=TABLE file={rel} line={lineno}");
    }
    if seg.contains('\\') {
        panic!("REFUSAL kind=ESCAPE file={rel} line={lineno}");
    }
    keyops_check_charset(seg, lineno, rel);
}

fn keyops_reduce_links(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let mut matched = false;
        for image in [true, false] {
            let open = if image {
                if chars[i] != '!' || chars.get(i + 1) != Some(&'[') {
                    continue;
                }
                i + 2
            } else {
                if chars[i] != '[' {
                    continue;
                }
                i + 1
            };
            let mut j = open;
            while j < chars.len() && chars[j] != ']' {
                j += 1;
            }
            if j >= chars.len() || chars.get(j + 1) != Some(&'(') {
                continue;
            }
            // Balanced destination close: a valid inline
            // destination may nest parens; stopping at the first
            // `)` would leave destination residue beside the
            // visible words.
            let Some(k) = keyops_scan_dest_close(&chars, j + 1) else {
                continue;
            };
            for &c in &chars[open..j] {
                out.push(c);
            }
            i = k + 1;
            matched = true;
            break;
        }
        if !matched {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

fn keyops_reduce_links_stream(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '!' && chars.get(i + 1) == Some(&'[') {
            let mut j = i + 2;
            while j < chars.len() && chars[j] != ']' {
                j += 1;
            }
            if j >= chars.len() {
                out.push(chars[i]);
                i += 1;
                continue;
            }
            if chars.get(j + 1) == Some(&'(') {
                // Balanced close (see keyops_reduce_links); an
                // unbalanced destination falls through to the
                // reference/shortcut forms below, as before.
                if let Some(k) = keyops_scan_dest_close(&chars, j + 1) {
                    for &c in &chars[i + 2..j] {
                        out.push(c);
                    }
                    i = k + 1;
                    continue;
                }
            }
            if chars.get(j + 1) == Some(&'[') {
                let mut k = j + 2;
                while k < chars.len() && chars[k] != ']' {
                    k += 1;
                }
                if k < chars.len() {
                    for &c in &chars[i + 2..j] {
                        out.push(c);
                    }
                    i = k + 1;
                    continue;
                }
            }
            for &c in &chars[i + 2..j] {
                out.push(c);
            }
            i = j + 1;
            continue;
        }
        if chars[i] == '[' {
            let mut j = i + 1;
            while j < chars.len() && chars[j] != ']' {
                j += 1;
            }
            if j >= chars.len() {
                out.push(chars[i]);
                i += 1;
                continue;
            }
            if chars.get(j + 1) == Some(&'(') {
                // Balanced close (see keyops_reduce_links); an
                // unbalanced destination falls through to the
                // reference/shortcut forms below, as before.
                if let Some(k) = keyops_scan_dest_close(&chars, j + 1) {
                    for &c in &chars[i + 1..j] {
                        out.push(c);
                    }
                    i = k + 1;
                    continue;
                }
            }
            if chars.get(j + 1) == Some(&'[') {
                let mut k = j + 2;
                while k < chars.len() && chars[k] != ']' {
                    k += 1;
                }
                if k < chars.len() {
                    for &c in &chars[i + 1..j] {
                        out.push(c);
                    }
                    i = k + 1;
                    continue;
                }
            }
            for &c in &chars[i + 1..j] {
                out.push(c);
            }
            i = j + 1;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn keyops_normalize_tail(s: &str) -> String {
    keyops_collapse(&s.replace(['–', '—'], "-").to_lowercase())
}

fn keyops_split_code_spans(text: &str) -> (Vec<(bool, String)>, bool) {
    let chars: Vec<char> = text.chars().collect();
    let mut segs: Vec<(bool, String)> = Vec::new();
    let mut cur = String::new();
    let mut i = 0;
    let mut in_code = false;
    let mut open_len = 0;
    while i < chars.len() {
        if chars[i] == '`' {
            let mut j = i;
            while j < chars.len() && chars[j] == '`' {
                j += 1;
            }
            if !in_code {
                if !cur.is_empty() {
                    segs.push((false, std::mem::take(&mut cur)));
                }
                in_code = true;
                open_len = j - i;
            } else if j - i == open_len {
                if !cur.is_empty() {
                    segs.push((true, std::mem::take(&mut cur)));
                }
                in_code = false;
            } else {
                let run: String = chars[i..j].iter().collect();
                cur.push_str(&run);
            }
            i = j;
        } else {
            cur.push(chars[i]);
            i += 1;
        }
    }
    if in_code {
        if !cur.is_empty() {
            segs.push((true, std::mem::take(&mut cur)));
        }
    } else if !cur.is_empty() {
        segs.push((false, std::mem::take(&mut cur)));
    }
    (segs, in_code)
}

fn keyops_process_line(line: &str, lineno: usize, rel: &str, strict: bool) -> String {
    let text = keyops_strip_structure(line, lineno, rel, strict);
    let (segs, unclosed) = keyops_split_code_spans(&text);
    if unclosed && strict {
        panic!("REFUSAL kind=UNCLOSED_CODE_SPAN file={rel} line={lineno}");
    }
    let mut out = String::new();
    for (is_code, seg) in &segs {
        if *is_code {
            if strict {
                keyops_check_charset(seg, lineno, rel);
            }
            out.push_str(seg);
        } else {
            let reduced = keyops_reduce_links(seg);
            if strict {
                keyops_detect_refusals(&reduced, lineno, rel);
                out.push_str(&reduced);
            } else {
                // Non-strict only: known inline tags are not
                // rendered words, so the folded leg sees past
                // them. Strict keeps refusing `<` (fail closed).
                out.push_str(&keyops_strip_tags(&reduced));
            }
        }
    }
    out
}

fn keyops_process_fence_line(line: &str, lineno: usize, rel: &str) -> String {
    let (segs, unclosed) = keyops_split_code_spans(line.trim());
    if unclosed {
        panic!("REFUSAL kind=UNCLOSED_CODE_SPAN file={rel} line={lineno}");
    }
    let mut out = String::new();
    for (_, seg) in &segs {
        keyops_check_charset(seg, lineno, rel);
        out.push_str(seg);
    }
    out
}

fn keyops_normalize_row(sent: &str) -> String {
    keyops_normalize_tail(&keyops_reduce_links_stream(&keyops_process_line(
        sent, 0, "", false,
    )))
}

// LENIENT-NORMALIZER-BEGIN (fix14 loop rule through fix17:
// mechanical text-segment transforms only -- destructive steps
// for PLAIN TEXT (the file lexer outside this region keeps code,
// comments and fences out). Reference labels strip by Caller-
// supplied def table; the boundary finders are shared with the
// refusal pre-pass outside this region -- enforced by the
// normalizer self-check test below).
fn keyops_scan_dest_close(chars: &[char], open: usize) -> Option<usize> {
    // `open` is the index of `(`. Raw paren-depth scan (no
    // escapes), newlines included: the matching `)`, or None if
    // unbalanced.
    let mut depth = 0usize;
    let mut j = open;
    while j < chars.len() {
        if chars[j] == '(' {
            depth += 1;
        } else if chars[j] == ')' {
            depth -= 1;
            if depth == 0 {
                return Some(j);
            }
        }
        j += 1;
    }
    None
}

const KEYOPS_KNOWN_TAG_NAMES: &[&str] = &[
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
    "details",
    "summary",
];

fn keyops_is_known_tag_at(chars: &[char], i: usize) -> bool {
    // Known-tag test (fix18, controller-ordered): `<`, optional
    // `/`, an ASCII letter plus alphanumerics, then whitespace,
    // `/` or `>` (so `<a@b.c>` emails and `<manifest.json>` are
    // NOT tags), with the lowercased name in KEYOPS_KNOWN_TAG_NAMES.
    // Anything else is bare prose or visible text and folds.
    // Common body elements only; placeholder-plausible names stay
    // visible. Extensions require review (hash-pinned).
    if chars[i] != '<' {
        return false;
    }
    let mut j = i + 1;
    if chars.get(j) == Some(&'/') {
        j += 1;
    }
    let Some(c) = chars.get(j) else {
        return false;
    };
    if !c.is_ascii_alphabetic() {
        return false;
    }
    let mut k = j;
    while k < chars.len() && chars[k].is_ascii_alphanumeric() {
        k += 1;
    }
    match chars.get(k) {
        Some(c)
            if *c == ' '
                || *c == '\t'
                || *c == '\n'
                || *c == '\r'
                || *c == '\x0c'
                || *c == '/'
                || *c == '>' =>
        {
            let name: String = chars[j..k].iter().collect();
            KEYOPS_KNOWN_TAG_NAMES
                .iter()
                .any(|t| *t == name.to_lowercase())
        }
        _ => false,
    }
}

fn keyops_scan_tag_close(chars: &[char], open: usize) -> Option<usize> {
    // `open` is the index of `<`. First `>` on the SAME line, or
    // None (multi-line spans are not tags: bare `<` folds, fix14
    // behavior).
    let mut j = open + 1;
    while j < chars.len() && chars[j] != '>' && chars[j] != '\n' {
        j += 1;
    }
    if j < chars.len() && chars[j] == '>' {
        Some(j)
    } else {
        None
    }
}

fn keyops_link_open_at(chars: &[char], close: usize) -> Option<usize> {
    // Backward bracket pairing (fix17): the `[` matching `]` at
    // `close` (nesting-aware), or None. Single source for the
    // dest fire-decision (strip and refusal agree).
    let mut depth = 0usize;
    let mut j = close;
    while j > 0 {
        j -= 1;
        if chars[j] == ']' {
            depth += 1;
        } else if chars[j] == '[' {
            if depth == 0 {
                return Some(j);
            }
            depth -= 1;
        }
    }
    None
}

fn keyops_is_defined_label_close(chars: &[char], close: usize, defs: &[String]) -> bool {
    // True when `]` at `close` ends a `][label]` use whose label
    // is defined (the pair's `[` is immediately preceded by `]`).
    // A dest opener there belongs to the label, not to link text,
    // so dest deletion must skip it.
    let Some(o) = keyops_link_open_at(chars, close) else {
        return false;
    };
    if o == 0 || chars[o - 1] != ']' {
        return false;
    }
    let label: String = chars[o + 1..close].iter().collect();
    let norm = keyops_normalize_ref_label(&label);
    defs.iter().any(|d| d == &norm)
}

fn keyops_strip_link_dests(text: &str, defs: &[String]) -> String {
    // Delete `](...)` destinations (fix17): fires only when `]`
    // closes a bracket pair (bare `](` is literal and stays) and
    // is NOT a defined-label close (a `(...)` after `[a][x]` is
    // literal text, not a destination). Balanced raw close
    // required, else stays for the fold (refusal decides
    // separately).
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == ']'
            && chars.get(i + 1) == Some(&'(')
            && keyops_link_open_at(&chars, i).is_some()
            && !keyops_is_defined_label_close(&chars, i, defs)
            && let Some(j) = keyops_scan_dest_close(&chars, i + 1)
        {
            i = j + 1;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn keyops_normalize_ref_label(s: &str) -> String {
    // Reference-label key: lowercase + ASCII-whitespace collapse
    // (both def and use sides; self-consistent by construction).
    s.to_lowercase()
        .split([' ', '\t', '\n', '\r', '\x0c'])
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

fn keyops_strip_ref_labels(text: &str, defs: &[String]) -> String {
    // A second reference label (`]` plus `[...]` through the FIRST
    // `]`) deletes ONLY when its normalized label has a reference
    // definition in the same file (fix17: undefined labels render
    // literally and must be kept). Covers full `[a][b]` and
    // collapsed `[a][]` uses. Unbalanced or undefined stays for
    // the fold. Runs AFTER dest deletion.
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == ']' && chars.get(i + 1) == Some(&'[') {
            let mut j = i + 2;
            while j < chars.len() && chars[j] != ']' {
                j += 1;
            }
            if j < chars.len() {
                let label: String = chars[i + 2..j].iter().collect();
                let norm = keyops_normalize_ref_label(&label);
                if defs.iter().any(|d| d == &norm) {
                    i = j + 1;
                    continue;
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn keyops_is_refdef_line(line: &str) -> bool {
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

fn keyops_strip_tags(text: &str) -> String {
    // Known-tag spans only (fix18): unknown tag-shaped tokens
    // are visible text and stay, as do bare `<` (comparisons),
    // unclosed tags and lone `>` -- no swallowed prose.
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        if keyops_is_known_tag_at(&chars, i)
            && let Some(j) = keyops_scan_tag_close(&chars, i)
        {
            i = j + 1;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn keyops_join_markup(text: &str) -> String {
    // DELETE (join, do not space) `*` and backtick (fix15 (c)
    // for genuine markup). `_` and `~` are NOT joined: intra-word
    // occurrences are visible literal text (CommonMark can never
    // make emphasis of intra-word `_`, single `~` is never
    // markup), so they fold to spaces like code does.
    text.chars().filter(|c| *c != '*' && *c != '`').collect()
}

fn keyops_fold_lenient_text(text: &str) -> String {
    let mut folded = String::with_capacity(text.len());
    for ch in text.chars() {
        match NFKC_FOLD.binary_search_by_key(&ch, |&(c, _)| c) {
            Ok(i) => folded.push_str(NFKC_FOLD[i].1),
            Err(_) => folded.push(ch),
        }
    }
    let mut typed = String::with_capacity(folded.len());
    for ch in folded.chars() {
        match TYPO_FOLD.binary_search_by_key(&ch, |&(c, _)| c) {
            Ok(i) => typed.push(TYPO_FOLD[i].1),
            Err(_) => typed.push(ch),
        }
    }
    let mut words: Vec<String> = Vec::new();
    let mut cur = String::new();
    let lowered: Vec<char> = typed.chars().flat_map(|c| c.to_lowercase()).collect();
    for (i, &ch) in lowered.iter().enumerate() {
        let word_char = ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-';
        let apos_kept = ch == '\''
            && i > 0
            && i + 1 < lowered.len()
            && lowered[i - 1].is_ascii_alphanumeric()
            && lowered[i + 1].is_ascii_alphanumeric();
        if word_char || apos_kept {
            cur.push(ch);
        } else if !cur.is_empty() {
            words.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words.join(" ")
}
