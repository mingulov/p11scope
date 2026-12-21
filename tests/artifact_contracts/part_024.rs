
/// Pin-omission proof prose must never again credit a bare merge with
/// observing the rejoin: rejoins are recorded at live-candidate commit,
/// projection merge, or final settle, and the fix5/fix6 rewrites moved
/// every site to the canonical committed-state-observation vocabulary. A
/// line-oriented grep missed one site split across a line break, so this
/// guard reduces every tracked text file to one lowercased word stream
/// (line breaks and comment markers vanish) and forbids the stale word
/// sequences anywhere, however wrapped. Qualified forms stay allowed: a
/// projection merge genuinely reads the committed store and latches entry
/// losses. `third-party/` and undecodable files are out of scope; so is
/// this file, which spells the forbidden sequences out as data below and
/// would otherwise match itself.
#[test]
fn pin_omission_proof_prose_carries_no_bare_merge_observer_claims() {
    let forbidden: &[&[&str]] = &[
        &["merge", "observed"],
        &["merge", "that", "observed"],
        &["merge", "saw"],
        &["merge", "whose", "plan"],
        &["last", "merge", "whose"],
        &["merge", "never", "heals"],
        &["merge", "observation"],
        &["merge", "observations"],
    ];
    let output = Command::new("git")
        .args(["ls-files", "-z"])
        .output()
        .expect("git ls-files must run from the package root");
    assert!(
        output.status.success(),
        "git ls-files failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut hits: Vec<String> = Vec::new();
    for chunk in output.stdout.split(|byte| *byte == 0) {
        if chunk.is_empty() {
            continue;
        }
        let path = String::from_utf8(chunk.to_vec()).expect("tracked paths must be UTF-8");
        if path.starts_with("third-party/")
            || path == "tests/artifact_contracts.rs"
            || path.starts_with("tests/artifact_contracts/part_")
        {
            continue;
        }
        let full = root.join(&path);
        if full
            .symlink_metadata()
            .is_ok_and(|meta| meta.file_type().is_symlink())
        {
            continue;
        }
        let bytes = match fs::read(&full) {
            Ok(bytes) => bytes,
            Err(error) => panic!("unreadable tracked file {path}: {error}"),
        };
        let text = match String::from_utf8(bytes) {
            Ok(text) => text,
            Err(_) => continue,
        };
        // One word stream: a word is ASCII alphanumerics plus `_`, so
        // identifiers stay whole while every comment marker, line break,
        // and punctuation run between prose words vanishes.
        let mut tokens: Vec<(&str, usize)> = Vec::new();
        let mut start: Option<usize> = None;
        for (index, byte) in text.bytes().enumerate() {
            let word = byte.is_ascii_alphanumeric() || byte == b'_';
            if word && start.is_none() {
                start = Some(index);
            } else if !word && let Some(from) = start.take() {
                tokens.push((&text[from..index], from));
            }
        }
        if let Some(from) = start.take() {
            tokens.push((&text[from..], from));
        }
        let lower: Vec<String> = tokens
            .iter()
            .map(|(word, _)| word.to_ascii_lowercase())
            .collect();
        for sequence in forbidden {
            let Some(merge_at) = sequence.iter().position(|word| *word == "merge") else {
                continue;
            };
            if lower.len() < sequence.len() {
                continue;
            }
            for index in 0..=lower.len() - sequence.len() {
                let window = &lower[index..index + sequence.len()];
                let matches = window
                    .iter()
                    .zip(sequence.iter())
                    .all(|(got, want)| got == want);
                if !matches {
                    continue;
                }
                let before = index + merge_at;
                if before > 0
                    && (lower[before - 1] == "projection" || lower[before - 1] == "committed")
                {
                    continue;
                }
                let byte = tokens[index].1;
                let line = text[..byte].bytes().filter(|b| *b == b'\n').count() + 1;
                let from = index.saturating_sub(2);
                let to = (index + sequence.len() + 4).min(tokens.len());
                let snippet = tokens[from..to]
                    .iter()
                    .map(|(word, _)| *word)
                    .collect::<Vec<_>>()
                    .join(" ");
                hits.push(format!(
                    "{}:{}: [{}] {snippet}",
                    path,
                    line,
                    sequence.join(" ")
                ));
            }
        }
    }
    assert!(
        hits.is_empty(),
        "stale bare-merge observer prose ({} site{}):\n{}",
        hits.len(),
        if hits.len() == 1 { "" } else { "s" },
        hits.join("\n")
    );
}

/// Owner-rule mention ledger (fail-closed, no classifier): every occurrence
/// of the ruled trigger tokens in shipped user-facing text is an explicit
/// ledger entry with a hand-written category and one-line reason.
///
/// Surface: `README.md`, `CHANGELOG.md`, every `README*` in the repository,
/// `docs/**/*.md` except `docs/superpowers/**` and `docs/notes/**`,
/// `deploy/**` (all files), help text in `src/cli.rs` (doc comments plus
/// string literals) and in `src/cli_validation.rs` (the flag-validation
/// text moved out of `src/cli.rs`; a `lib.rs` sibling the split read does
/// not reach), gap text in `src/inventory/**/*.rs` (doc comments plus
/// string literals; files with `test` in the path are test code, not shipped
/// text). No man pages exist; `--help` comes from `src/cli.rs`.
/// Identity: (file, sha256 of the whitespace-normalized sentence) with an
/// occurrence count. Categories: describes-a-mode, known-issue-fact,
/// not-advice, known-later (frozen src/ text with a pointer; src/ frozen
/// this round). Regenerate with `scripts/generate-owner-rule-ledger.py write`
/// after hand-writing each new entry and rewording advice (never ledger
/// forbidden advice as guidance).
const OWNER_LEDGER_PATH: &str = "scripts/owner-rule-ledger.json";
const OWNER_LEDGER_SCHEMA: &str = "p11scope/owner-rule-ledger/v2";

/// Planted bypass samples (round-19 same-sentence append, substitution
/// forms, quiet/host nouns, rather-than, fewer-jobs, plus Devin r20 finding
/// 2/3: bare run, idle host, less overlap, non-initial capture-with).
/// Each must carry triggers yet match no ledger entry (red).
const OWNER_LEDGER_PLANTS: &[&str] = &[
    "No miss was seen on quiet hosts (0/120 on Fedora) and use --pid, not --system, for exact results.",
    "Use --pid, not --system, for exact results.",
    "Use a host that is quiet for exact results.",
    "Capture busy workloads with --pid rather than --system.",
    "Rerun the capture with fewer jobs on a quieter host.",
    "Use run instead of --system for exact results.",
    "Run on an idle host for exact results.",
    "Use a host with less overlap for exact results.",
    "For exact results, capture with --pid.",
];

fn owner_ledger_walk(dir: &str, out: &mut Vec<String>) {
    owner_ledger_walk_pruned(dir, &[], out);
}

fn owner_ledger_walk_pruned(dir: &str, prune: &[&str], out: &mut Vec<String>) {
    let mut stack = vec![dir.to_string()];
    while let Some(d) = stack.pop() {
        let entries = std::fs::read_dir(&d).unwrap_or_else(|e| panic!("ledger walk {d}: {e}"));
        for entry in entries {
            let entry = entry.unwrap_or_else(|e| panic!("ledger walk entry {d}: {e}"));
            let path = entry.path();
            let rel = path.to_string_lossy().replace('\\', "/");
            let rel = rel.strip_prefix("./").unwrap_or(&rel).to_string();
            if prune.contains(&rel.as_str()) {
                continue;
            }
            let ft = entry
                .file_type()
                .unwrap_or_else(|e| panic!("ledger file type {rel}: {e}"));
            if ft.is_dir() && entry.file_name().to_string_lossy().starts_with('.') {
                continue;
            }
            if ft.is_dir() {
                stack.push(rel);
            } else if std::fs::metadata(&path)
                .map(|m| m.is_file())
                .unwrap_or(false)
            {
                out.push(rel);
            }
        }
    }
}

fn owner_ledger_is_readme(path: &str) -> bool {
    path.rsplit('/')
        .next()
        .is_some_and(|base| base.starts_with("README"))
}

fn owner_ledger_surface() -> Vec<String> {
    let mut out = vec![
        "README.md".to_string(),
        "CHANGELOG.md".to_string(),
        "src/cli.rs".to_string(),
        "src/cli_validation.rs".to_string(),
    ];
    let mut docs = Vec::new();
    owner_ledger_walk("docs", &mut docs);
    out.extend(docs.into_iter().filter(|p| {
        p.ends_with(".md") && !p.starts_with("docs/superpowers/") && !p.starts_with("docs/notes/")
    }));
    let mut deploy = Vec::new();
    owner_ledger_walk("deploy", &mut deploy);
    out.extend(deploy);
    let mut inv = Vec::new();
    owner_ledger_walk("src/inventory", &mut inv);
    out.extend(
        inv.into_iter()
            .filter(|p| p.ends_with(".rs") && !p.to_lowercase().contains("test")),
    );
    let mut all = Vec::new();
    owner_ledger_walk_pruned(".", &[".git", "target", "third-party/src"], &mut all);
    out.extend(all.into_iter().filter(|p| owner_ledger_is_readme(p)));
    out.sort();
    out.dedup();
    out
}

/// (text, start_line_1based) segments: blank-line blocks of a text file.
fn owner_ledger_text_segments(text: &str) -> Vec<(String, usize)> {
    let mut segs = Vec::new();
    let mut cur: Vec<&str> = Vec::new();
    let mut start = 0;
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            if !cur.is_empty() {
                segs.push((cur.join("\n"), start));
                cur.clear();
            }
        } else {
            if cur.is_empty() {
                start = i + 1;
            }
            cur.push(line);
        }
    }
    if !cur.is_empty() {
        segs.push((cur.join("\n"), start));
    }
    segs
}

/// Strip Rust `\` + newline + indent continuations (naive, identical to the
/// generator: an escaped backslash before the newline is not special-cased
/// on either side).
fn owner_ledger_strip_continuations(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(pos) = rest.find("\\\n") {
        out.push_str(&rest[..pos]);
        let mut j = pos + 2;
        let b = rest.as_bytes();
        while j < b.len() && (b[j] == b' ' || b[j] == b'\t') {
            j += 1;
        }
        rest = &rest[j..];
    }
    out.push_str(rest);
    out
}

/// Doc-comment blocks plus string-literal contents of a Rust file, each
/// with its start line. State machine shared exactly with the generator:
/// NORMAL, LINE, BLOCK (nested), STR (escapes kept raw), CHAR (validated
/// 'x'/escapes only, else a lifetime quote), RAW (r"..." / r#"..."#).
fn owner_ledger_rs_segments(text: &str) -> Vec<(String, usize)> {
    fn flush(segs: &mut Vec<(String, usize)>, doc: &mut Vec<String>, start: usize) {
        if !doc.is_empty() {
            segs.push((doc.join("\n"), start));
            doc.clear();
        }
    }
    let mut segs = Vec::new();
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut i = 0;
    let mut line = 1usize;
    let mut doc_lines: Vec<String> = Vec::new();
    let mut doc_start = 0usize;
    while i < n {
        let c = bytes[i];
        if c == b'\n' {
            line += 1;
            i += 1;
            let mut j = i;
            while j < n && bytes[j] != b'\n' {
                j += 1;
            }
            let nxt = &text[i..j];
            let t = nxt.trim_start();
            if !(t.starts_with("///") || t.starts_with("//!")) {
                flush(&mut segs, &mut doc_lines, doc_start);
            }
            continue;
        }
        if c == b'/' && i + 1 < n && bytes[i + 1] == b'/' {
            if i + 2 < n && (bytes[i + 2] == b'/' || bytes[i + 2] == b'!') {
                if doc_lines.is_empty() {
                    doc_start = line;
                }
                let mut j = i;
                while j < n && bytes[j] != b'\n' {
                    j += 1;
                }
                let mut body = &text[i + 3..j];
                if let Some(stripped) = body.strip_prefix(' ') {
                    body = stripped;
                }
                doc_lines.push(body.to_string());
                i = j;
                continue;
            }
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            flush(&mut segs, &mut doc_lines, doc_start);
            let mut depth = 1;
            i += 2;
            while i < n && depth > 0 {
                if bytes[i] == b'\n' {
                    line += 1;
                } else if bytes[i] == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 1;
                } else if bytes[i] == b'*' && i + 1 < n && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 1;
                }
                i += 1;
            }
            continue;
        }
        if c == b'"' {
            flush(&mut segs, &mut doc_lines, doc_start);
            let start = line;
            i += 1;
            let content_start = i;
            while i < n {
                let d = bytes[i];
                if d == b'\\' && i + 1 < n {
                    i += 2;
                    continue;
                }
                if d == b'"' {
                    break;
                }
                if d == b'\n' {
                    line += 1;
                }
                i += 1;
            }
            let lit = owner_ledger_strip_continuations(&text[content_start..i]);
            if i < n {
                i += 1;
            }
            segs.push((lit, start));
            continue;
        }
        if c == b'r' && i + 1 < n && (bytes[i + 1] == b'#' || bytes[i + 1] == b'"') {
            let mut j = i + 1;
            let mut hashes = 0;
            while j < n && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < n && bytes[j] == b'"' {
                flush(&mut segs, &mut doc_lines, doc_start);
                let start = line;
                j += 1;
                let content_start = j;
                let closer = format!("\"{}", "#".repeat(hashes));
                let cb = closer.as_bytes();
                while j < n && !bytes[j..].starts_with(cb) {
                    if bytes[j] == b'\n' {
                        line += 1;
                    }
                    j += 1;
                }
                let lit = owner_ledger_strip_continuations(&text[content_start..j]);
                j += cb.len();
                i = j;
                segs.push((lit, start));
                continue;
            }
            i += 1;
            continue;
        }
        if c == b'\'' {
            if i + 2 < n && bytes[i + 2] == b'\'' {
                i += 3;
                continue;
            }
            if i + 1 < n && bytes[i + 1] == b'\\' {
                let mut j = i + 2;
                while j < n && bytes[j] != b'\'' && bytes[j] != b'\n' {
                    j += 1;
                }
                i = if j < n && bytes[j] == b'\'' { j + 1 } else { j };
                continue;
            }
            i += 1;
            continue;
        }
        i += 1;
    }
    flush(&mut segs, &mut doc_lines, doc_start);
    segs
}

/// Split one segment into normalized sentences (blank-line blocks, lines
/// joined, split after `.`/`!`/`?` followed by whitespace).
fn owner_ledger_sentences(seg: &str) -> Vec<String> {
    let mut blocks: Vec<String> = Vec::new();
    let mut cur = String::new();
    for line in seg.lines() {
        if line.trim().is_empty() {
            if !cur.is_empty() {
                blocks.push(std::mem::take(&mut cur));
            }
        } else {
            if !cur.is_empty() {
                cur.push(' ');
            }
            cur.push_str(line.trim());
        }
    }
    if !cur.is_empty() {
        blocks.push(cur);
    }
    let mut out = Vec::new();
    for block in blocks {
        let joined = block.split_whitespace().collect::<Vec<_>>().join(" ");
        let bytes = joined.as_bytes();
        let mut start = 0;
        let mut i = 0;
        while i < bytes.len() {
            let end = bytes[i] == b'.' || bytes[i] == b'!' || bytes[i] == b'?';
            if end && i + 1 < bytes.len() && bytes[i + 1].is_ascii_whitespace() {
                let mut j = i + 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                out.push(joined[start..i + 1].trim().to_string());
                start = j;
                i = j;
            } else {
                i += 1;
            }
        }
        let tail = joined[start..].trim();
        if !tail.is_empty() {
            out.push(tail.to_string());
        }
    }
    out
}

fn owner_ledger_word_start(low: &str, word: &str) -> bool {
    low.match_indices(word).any(|(i, _)| {
        i == 0 || {
            let b = low.as_bytes()[i - 1];
            !b.is_ascii_alphanumeric() && b != b'_'
        }
    })
}

fn owner_ledger_whole_word(low: &str, word: &str) -> bool {
    low.match_indices(word).any(|(i, _)| {
        let before = i == 0 || {
            let b = low.as_bytes()[i - 1];
            !b.is_ascii_alphanumeric() && b != b'_'
        };
        let after = i + word.len() == low.len() || {
            let b = low.as_bytes()[i + word.len()];
            !b.is_ascii_alphanumeric() && b != b'_'
        };
        before && after
    })
}

/// Scope/advice context for a bare `run` word (must match the generator):
/// a scope flag or a substitution/advice word in the same sentence.
fn owner_ledger_run_context(low: &str) -> bool {
    low.contains("--pid")
        || low.contains("--cgroup")
        || low.contains("--system")
        || owner_ledger_whole_word(low, "scope")
        || owner_ledger_whole_word(low, "scopes")
        || owner_ledger_whole_word(low, "use")
        || owner_ledger_whole_word(low, "uses")
        || owner_ledger_whole_word(low, "using")
        || owner_ledger_whole_word(low, "instead")
        || owner_ledger_whole_word(low, "rather")
        || owner_ledger_whole_word(low, "with")
        || owner_ledger_whole_word(low, "choose")
        || owner_ledger_whole_word(low, "prefer")
        || owner_ledger_whole_word(low, "switch")
        || owner_ledger_whole_word(low, "wrap")
        || owner_ledger_whole_word(low, "capture")
}

/// Trigger tokens in canonical order (must match the generator).
fn owner_ledger_triggers(sentence: &str) -> Vec<&'static str> {
    let low = sentence.to_lowercase();
    let mut hits = Vec::new();
    if low.contains("--pid") {
        hits.push("--pid");
    }
    if low.contains("--cgroup") {
        hits.push("--cgroup");
    }
    if low.contains("`run`")
        || low.contains("p11scope run")
        || (owner_ledger_whole_word(&low, "run") && owner_ledger_run_context(&low))
    {
        hits.push("run");
    }
    if low.contains("quiet") {
        hits.push("quiet");
    }
    if owner_ledger_word_start(&low, "idle") {
        hits.push("idle");
    }
    if low.contains("larger host") || low.contains("larger-host") {
        hits.push("larger-host");
    }
    if low.contains("bigger host") || low.contains("bigger-host") {
        hits.push("bigger-host");
    }
    if owner_ledger_word_start(&low, "narrow") {
        hits.push("narrow");
    }
    if owner_ledger_word_start(&low, "overlap") {
        hits.push("overlap");
    }
    if low.contains("concurr") {
        hits.push("concurrency");
    }
    if owner_ledger_whole_word(&low, "fewer") {
        hits.push("fewer");
    }
    if sentence.contains("--module") {
        hits.push("--module");
    }
    if sentence.contains("--max-scan-pids") {
        hits.push("--max-scan-pids");
    }
    if low.contains("one capture per") {
        hits.push("one-capture-per");
    }
    if low.contains("at a time") {
        hits.push("at-a-time");
    }
    hits
}

fn owner_ledger_sha256(sentence: &str) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(sentence.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join("")
}

#[derive(Debug)]
enum OwnerLedgerJson {
    Str(String),
    Num(i64),
    Arr(Vec<OwnerLedgerJson>),
    Obj(Vec<(String, OwnerLedgerJson)>),
}

struct OwnerLedgerParser<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> OwnerLedgerParser<'a> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    fn string(&mut self) -> String {
        assert_eq!(self.b[self.i], b'"', "ledger string must open");
        self.i += 1;
        let mut out = String::new();
        while self.i < self.b.len() {
            let c = self.b[self.i];
            if c == b'"' {
                self.i += 1;
                return out;
            }
            if c == b'\\' {
                self.i += 1;
                match self.b[self.i] {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0C'),
                    _ => panic!("bad ledger escape (no \\u: generator uses raw UTF-8)"),
                }
                self.i += 1;
                continue;
            }
            let s = std::str::from_utf8(&self.b[self.i..]).expect("ledger utf-8");
            let ch = s.chars().next().expect("ledger char");
            out.push(ch);
            self.i += ch.len_utf8();
        }
        panic!("unterminated ledger string");
    }

    fn number(&mut self) -> i64 {
        let start = self.i;
        if self.b[self.i] == b'-' {
            self.i += 1;
        }
        while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
            self.i += 1;
        }
        std::str::from_utf8(&self.b[start..self.i])
            .expect("ledger number utf-8")
            .parse()
            .expect("ledger number")
    }

    fn value(&mut self) -> OwnerLedgerJson {
        self.ws();
        assert!(self.i < self.b.len(), "truncated ledger");
        if self.b[self.i] == b'-' || self.b[self.i].is_ascii_digit() {
            return OwnerLedgerJson::Num(self.number());
        }
        match self.b[self.i] {
            b'"' => OwnerLedgerJson::Str(self.string()),
            b'[' => {
                self.i += 1;
                let mut items = Vec::new();
                self.ws();
                if self.b[self.i] == b']' {
                    self.i += 1;
                    return OwnerLedgerJson::Arr(items);
                }
                loop {
                    items.push(self.value());
                    self.ws();
                    if self.b[self.i] == b',' {
                        self.i += 1;
                        continue;
                    }
                    assert_eq!(self.b[self.i], b']', "ledger array must close");
                    self.i += 1;
                    return OwnerLedgerJson::Arr(items);
                }
            }
            b'{' => {
                self.i += 1;
                let mut items = Vec::new();
                self.ws();
                if self.b[self.i] == b'}' {
                    self.i += 1;
                    return OwnerLedgerJson::Obj(items);
                }
                loop {
                    self.ws();
                    let key = self.string();
                    self.ws();
                    assert_eq!(self.b[self.i], b':', "ledger pair must split");
                    self.i += 1;
                    let val = self.value();
                    items.push((key, val));
                    self.ws();
                    if self.b[self.i] == b',' {
                        self.i += 1;
                        continue;
                    }
                    assert_eq!(self.b[self.i], b'}', "ledger object must close");
                    self.i += 1;
                    return OwnerLedgerJson::Obj(items);
                }
            }
            c => panic!("unexpected ledger byte {c}"),
        }
    }
}

struct OwnerLedgerEntry {
    file: String,
    line: i64,
    triggers: Vec<String>,
    sentence: String,
    sha256: String,
    category: String,
    reason: String,
    count: i64,
}

fn owner_ledger_expect_str(val: OwnerLedgerJson, what: &str) -> String {
    let OwnerLedgerJson::Str(s) = val else {
        panic!("ledger {what} must be a string");
    };
    s
}

fn owner_ledger_expect_num(val: OwnerLedgerJson, what: &str) -> i64 {
    let OwnerLedgerJson::Num(n) = val else {
        panic!("ledger {what} must be a number");
    };
    n
}

fn owner_ledger_load() -> (Vec<String>, Vec<OwnerLedgerEntry>) {
    let text = read(OWNER_LEDGER_PATH);
    let mut parser = OwnerLedgerParser {
        b: text.as_bytes(),
        i: 0,
    };
    let root = parser.value();
    parser.ws();
    assert!(
        parser.i == parser.b.len(),
        "ledger has trailing bytes after the root value"
    );
    let OwnerLedgerJson::Obj(top) = root else {
        panic!("ledger root must be an object");
    };
    let mut seen_top = std::collections::HashSet::new();
    for (key, _) in &top {
        assert!(seen_top.insert(key), "duplicate ledger top key {key}");
    }
    let mut keys: Vec<&str> = top.iter().map(|(k, _)| k.as_str()).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        ["entries", "schema", "surface"],
        "ledger top-level keys must be exactly schema/surface/entries"
    );
    let mut surface = Vec::new();
    let mut entries = Vec::new();
    for (key, val) in top {
        if key == "schema" {
            let schema = owner_ledger_expect_str(val, "schema");
            assert_eq!(schema, OWNER_LEDGER_SCHEMA, "ledger schema version");
        } else if key == "surface" {
            let OwnerLedgerJson::Arr(items) = val else {
                panic!("ledger surface must be an array");
            };
            for item in items {
                surface.push(owner_ledger_expect_str(item, "surface entry"));
            }
        } else if key == "entries" {
            let OwnerLedgerJson::Arr(items) = val else {
                panic!("ledger entries must be an array");
            };
            for item in items {
                let OwnerLedgerJson::Obj(fields) = item else {
                    panic!("ledger entry must be an object");
                };
                let mut seen = std::collections::HashSet::new();
                for (fk, _) in &fields {
                    assert!(seen.insert(fk), "duplicate ledger entry key {fk}");
                }
                let mut names: Vec<&str> = fields.iter().map(|(k, _)| k.as_str()).collect();
                names.sort_unstable();
                assert_eq!(
                    names,
                    [
                        "category", "count", "file", "line", "reason", "sentence", "sha256",
                        "triggers"
                    ],
                    "ledger entry keys must be exactly the schema set"
                );
                let mut file = None;
                let mut line = None;
                let mut triggers = None;
                let mut sentence = None;
                let mut sha256 = None;
                let mut category = None;
                let mut reason = None;
                let mut count = None;
                for (fk, fv) in fields {
                    match fk.as_str() {
                        "file" => file = Some(owner_ledger_expect_str(fv, "file")),
                        "line" => line = Some(owner_ledger_expect_num(fv, "line")),
                        "triggers" => {
                            let OwnerLedgerJson::Arr(items) = fv else {
                                panic!("ledger triggers must be an array");
                            };
                            let mut ts = Vec::new();
                            for item in items {
                                ts.push(owner_ledger_expect_str(item, "trigger"));
                            }
                            triggers = Some(ts);
                        }
                        "sentence" => {
                            sentence = Some(owner_ledger_expect_str(fv, "sentence"));
                        }
                        "sha256" => sha256 = Some(owner_ledger_expect_str(fv, "sha256")),
                        "category" => {
                            category = Some(owner_ledger_expect_str(fv, "category"));
                        }
                        "reason" => reason = Some(owner_ledger_expect_str(fv, "reason")),
                        "count" => count = Some(owner_ledger_expect_num(fv, "count")),
                        other => panic!("unknown ledger entry key {other}"),
                    }
                }
                entries.push(OwnerLedgerEntry {
                    file: file.expect("ledger entry needs file"),
                    line: line.expect("ledger entry needs line"),
                    triggers: triggers.expect("ledger entry needs triggers"),
                    sentence: sentence.expect("ledger entry needs sentence"),
                    sha256: sha256.expect("ledger entry needs sha256"),
                    category: category.expect("ledger entry needs category"),
                    reason: reason.expect("ledger entry needs reason"),
                    count: count.expect("ledger entry needs count"),
                });
            }
        }
    }
    let mut surface_sorted = surface.clone();
    surface_sorted.sort();
    surface_sorted.dedup();
    assert_eq!(
        surface, surface_sorted,
        "ledger surface must be sorted and unique"
    );
    (surface, entries)
}
