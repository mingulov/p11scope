//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Kernel-program counter-atomicity and start-map scrub policies.
//!
//! Class 1 (lost BPF evidence counts): uprobe programs are preemptible on
//! Linux 6.1+ (see `counter_add` in `crates/ebpf/src/main.rs`), so every
//! shared map-value counter update in `crates/ebpf` (Rust `src` and native
//! C) must use the atomic policy: `counter_add` / `counter_max` / non-fetch
//! `atomic_xadd` / CAS in Rust, `__sync_fetch_and_add` /
//! `__sync_val_compare_and_swap` (or the file-local wrappers `count`,
//! `pw_add`, `bank_increment`, ...) in C. The tests below fail on any plain
//! read-modify-write of a map value. The Rust scan forbids plain stores back
//! through `get_ptr_mut` cells; the C scan enumerates every remaining plain
//! increment and pins each to a single-writer ownership guard with an exact
//! count. Full-overwrite stores (initialization under ownership, sticky
//! idempotent words, observability snapshots) are not read-modify-writes
//! and are outside these checks by shape.
//!
//! Class 2 (per-call start rows leaked at thread exit/exec): every non-LRU
//! per-call start map keyed by thread in an indefinite-capture object must
//! be scrubbed at both `sched_process_exit` and `sched_process_exec`. The
//! scrub test enumerates every `StartKey`-shaped map mechanically and pins
//! each disposition; a new start map, a removed scrub, or cleanup detached
//! from either root fails.
//!
//! Guard vocabulary for the class-1 C pins: TASK_STORAGE_SINGLE_WRITER (a
//! field of the current task's own `thread_owner` row: preemption switches
//! tasks, so no other writer can touch it), RING_OR_STACK_OWNED (a ring
//! reservation tail or a stack out-parameter, never a shared map cell).

use std::collections::BTreeMap;
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read_source(relative: &str) -> String {
    let path = repo_root().join(relative);
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("read {relative}: {error}"))
}

/// Strip `//` and `/* */` comments and blank string/char literal contents,
/// replacing every consumed byte except `\n` with a space so line numbers
/// survive for the scans below.
fn clean_source(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut blank = vec![false; bytes.len()];
    let mut i = 0;
    while i < bytes.len() {
        let rest = &bytes[i..];
        if rest.starts_with(b"//") {
            let mut j = i + 2;
            while j < bytes.len() && bytes[j] != b'\n' {
                blank[j] = true;
                j += 1;
            }
            i = j;
        } else if rest.starts_with(b"/*") {
            blank[i] = true;
            blank[i + 1] = true;
            let mut j = i + 2;
            while j + 1 < bytes.len() && !(bytes[j] == b'*' && bytes[j + 1] == b'/') {
                blank[j] = true;
                j += 1;
            }
            if j + 1 < bytes.len() {
                blank[j] = true;
                blank[j + 1] = true;
                j += 2;
            }
            i = j;
        } else if bytes[i] == b'"' {
            blank[i] = true;
            let mut j = i + 1;
            while j < bytes.len() && bytes[j] != b'"' {
                if bytes[j] == b'\\' && j + 1 < bytes.len() {
                    blank[j] = true;
                    blank[j + 1] = true;
                    j += 2;
                } else {
                    blank[j] = true;
                    j += 1;
                }
            }
            if j < bytes.len() {
                blank[j] = true;
                j += 1;
            }
            i = j;
        } else if bytes[i] == b'r' && rest.len() > 1 && (rest[1] == b'"' || rest[1] == b'#') {
            // Rust raw string r"..." / r#"..."#.
            let mut hashes = 0;
            while 1 + hashes < rest.len() && rest[1 + hashes] == b'#' {
                hashes += 1;
            }
            if 1 + hashes < rest.len() && rest[1 + hashes] == b'"' {
                let mut j = i + 2 + hashes;
                blank[i..j].fill(true);
                loop {
                    if j >= bytes.len() {
                        break;
                    }
                    if bytes[j] == b'"' {
                        let mut k = j + 1;
                        let mut seen = 0;
                        while seen < hashes && k < bytes.len() && bytes[k] == b'#' {
                            seen += 1;
                            k += 1;
                        }
                        blank[j..k].fill(true);
                        j = k;
                        if seen == hashes {
                            break;
                        }
                    } else {
                        blank[j] = true;
                        j += 1;
                    }
                }
                i = j;
            } else {
                i += 1;
            }
        } else if bytes[i] == b'\'' {
            // Char literal 'x' / '\n' only; lifetimes ('a, 'static) stay.
            let esc = i + 3 < bytes.len() && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'';
            let plain = i + 2 < bytes.len() && bytes[i + 1] != b'\\' && bytes[i + 2] == b'\'';
            if esc {
                blank[i..i + 4].fill(true);
                i += 4;
            } else if plain {
                blank[i..i + 3].fill(true);
                i += 3;
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    let mut out = Vec::with_capacity(bytes.len());
    for (n, byte) in bytes.iter().enumerate() {
        if blank[n] && *byte != b'\n' {
            out.push(b' ');
        } else {
            out.push(*byte);
        }
    }
    String::from_utf8(out).expect("BPF sources are UTF-8")
}

struct Function {
    name: String,
    header_line: usize, // 1-based
    end_line: usize,    // 1-based, closing brace
    text: String,       // header line through closing brace
}

fn is_ident_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn line_starts(text: &str) -> Vec<usize> {
    let mut starts = vec![0];
    for (n, byte) in text.as_bytes().iter().enumerate() {
        if *byte == b'\n' {
            starts.push(n + 1);
        }
    }
    starts
}

fn line_of(starts: &[usize], offset: usize) -> usize {
    match starts.binary_search(&offset) {
        Ok(n) => n + 1,
        Err(n) => n,
    }
}

/// Byte offset of the `}` matching the `{` at `open`, on cleaned text where
/// every remaining brace is real.
fn match_brace(clean: &str, open: usize) -> Option<usize> {
    let bytes = clean.as_bytes();
    assert_eq!(bytes[open], b'{');
    let mut depth = 0;
    for (n, byte) in bytes.iter().enumerate().skip(open) {
        if *byte == b'{' {
            depth += 1;
        } else if *byte == b'}' {
            depth -= 1;
            if depth == 0 {
                return Some(n);
            }
        }
    }
    None
}

/// (`name`, byte offset of `(` within the line) for a Rust `fn` item.
fn rust_fn_header(line: &str) -> Option<(String, usize)> {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        let is_fn = bytes[i] == b'f'
            && bytes[i + 1] == b'n'
            && (i == 0 || !is_ident_byte(bytes[i - 1]))
            && (i + 2 >= bytes.len() || !is_ident_byte(bytes[i + 2]));
        if is_fn {
            let mut j = i + 2;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            let name_start = j;
            while j < bytes.len() && is_ident_byte(bytes[j]) {
                j += 1;
            }
            if name_start == j {
                return None;
            }
            let name = line[name_start..j].to_string();
            while j < bytes.len() && bytes[j] != b'(' {
                j += 1;
            }
            if j < bytes.len() {
                return Some((name, j));
            }
            return None;
        }
        i += 1;
    }
    None
}

/// (`name`, byte offset of `(` within `lines[index]`) for a C function
/// definition. Multi-line headers are joined (up to six lines); prototypes,
/// calls, control statements and `SEC("...")` markers are refused.
fn c_fn_header(lines: &[&str], index: usize) -> Option<(String, usize)> {
    let first = lines[index];
    let open_in_first = first.as_bytes().iter().position(|byte| *byte == b'(')?;
    let trimmed = first.trim_start();
    for keyword in [
        "if", "for", "while", "switch", "return", "typedef", "struct", "union", "enum", "sizeof",
    ] {
        if let Some(rest) = trimmed.strip_prefix(keyword)
            && (rest.is_empty() || !is_ident_byte(rest.as_bytes()[0]))
        {
            return None;
        }
    }
    if trimmed.starts_with('#') {
        return None;
    }
    let mut joined = first.to_string();
    let mut balance = 0i32;
    let mut saw_paren = false;
    let mut lookahead = index;
    while lookahead < lines.len() && lookahead < index + 6 {
        for byte in lines[lookahead].as_bytes() {
            if *byte == b'(' {
                balance += 1;
                saw_paren = true;
            } else if *byte == b')' {
                balance -= 1;
            }
        }
        if saw_paren && balance == 0 {
            break;
        }
        if lines[lookahead].contains(';') || lines[lookahead].contains('{') {
            break;
        }
        lookahead += 1;
        if lookahead < lines.len() {
            joined.push(' ');
            joined.push_str(lines[lookahead].trim());
        }
    }
    let bytes = joined.as_bytes();
    let close = bytes.iter().rposition(|byte| *byte == b')')?;
    let after = joined[close + 1..].trim();
    if !(after.is_empty() || after.starts_with('{')) {
        return None;
    }
    // The name precedes the parameter list: the `(` matching the final `)`,
    // so `__attribute__((noinline)) u32 f(void)` names `f`, not the macro.
    let mut depth = 0i32;
    let mut open = None;
    for (n, byte) in bytes[..=close].iter().enumerate().rev() {
        if *byte == b')' {
            depth += 1;
        } else if *byte == b'(' {
            depth -= 1;
            if depth == 0 {
                open = Some(n);
                break;
            }
        }
    }
    let open = open?;
    if joined[..open].contains('=') {
        return None;
    }
    let prefix = joined[..open].trim_end_matches(['*', ' ', '\t']);
    let name = prefix
        .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .next()
        .unwrap_or("")
        .to_string();
    if name.is_empty() {
        return None;
    }
    // Control statements and section macros (SEC, PW_SEC, ...) never define.
    if ["if", "for", "while", "switch", "return"].contains(&name.as_str()) {
        return None;
    }
    if name
        .bytes()
        .all(|b| b.is_ascii_uppercase() || b == b'_' || b.is_ascii_digit())
    {
        return None;
    }
    // The declaration scan restarts at the first `(` on the source line.
    Some((name, open_in_first))
}

fn split_functions(clean: &str, rust: bool) -> Vec<Function> {
    let bytes = clean.as_bytes();
    let starts = line_starts(clean);
    let lines: Vec<&str> = clean.split('\n').collect();
    // Backslash continuations belong to their directive, never a header.
    let continued: Vec<bool> = lines
        .iter()
        .enumerate()
        .map(|(n, _)| n > 0 && lines[n - 1].trim_end().ends_with('\\'))
        .collect();
    let mut functions = Vec::new();
    let mut line = 0;
    while line < lines.len() {
        if !rust && continued[line] {
            line += 1;
            continue;
        }
        let header = if rust {
            rust_fn_header(lines[line]).map(|(name, paren)| (name, starts[line] + paren))
        } else {
            c_fn_header(&lines, line).map(|(name, paren)| (name, starts[line] + paren))
        };
        let Some((name, paren_at)) = header else {
            line += 1;
            continue;
        };
        // The declaration ends at the first `{` (definition) or `;`
        // (prototype/extern decl) at paren depth 0.
        let mut depth = 0i32;
        let mut k = paren_at;
        let mut open = None;
        while k < bytes.len() {
            match bytes[k] {
                b'(' => depth += 1,
                b')' => depth -= 1,
                b'{' if depth == 0 => {
                    open = Some(k);
                    break;
                }
                b';' if depth == 0 => break,
                _ => {}
            }
            k += 1;
        }
        let Some(open) = open else {
            line += 1;
            continue;
        };
        let close = match_brace(clean, open).expect("balanced braces in BPF sources");
        let end_line = line_of(&starts, close);
        let text = clean[starts[line]..=close].to_string();
        functions.push(Function {
            name,
            header_line: line + 1,
            end_line,
            text,
        });
        line = end_line; // resume after the close: nested items stay inside
    }
    functions
}

fn function_at(functions: &[Function], line: usize) -> Option<&Function> {
    functions
        .iter()
        .find(|f| f.header_line <= line && line <= f.end_line)
}

fn function_named<'a>(functions: &'a [Function], name: &str) -> Option<&'a Function> {
    functions.iter().find(|f| f.name == name)
}

const RUST_BPF_FILES: &[&str] = &[
    "crates/ebpf/src/main.rs",
    "crates/ebpf/src/inventory.rs",
    "crates/ebpf/src/inventory_callers.rs",
    "crates/ebpf/src/inventory_info.rs",
    "crates/ebpf/src/journal_roots.rs",
    "crates/ebpf/src/counter_bank_proof.rs",
    "crates/ebpf/src/image_bank_proof.rs",
];

#[test]
fn rust_bpf_files_are_exactly_the_pinned_set() {
    let mut found: Vec<String> = std::fs::read_dir(repo_root().join("crates/ebpf/src"))
        .expect("list crates/ebpf/src")
        .map(|entry| {
            entry
                .expect("dir entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name.ends_with(".rs"))
        .collect();
    found.sort();
    let mut pinned: Vec<String> = RUST_BPF_FILES
        .iter()
        .map(|path| path.rsplit('/').next().expect("basename").to_string())
        .collect();
    pinned.sort();
    assert_eq!(
        found, pinned,
        "crates/ebpf/src/*.rs changed: extend RUST_BPF_FILES and the scans below"
    );
}

struct RustBinding {
    var: String,
}

fn word_at(line: &str, mut pos: usize) -> (String, usize) {
    let bytes = line.as_bytes();
    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    let start = pos;
    while pos < bytes.len() && is_ident_byte(bytes[pos]) {
        pos += 1;
    }
    (line[start..pos].to_string(), pos)
}

/// Parse `let [mut] VAR =` / `let [mut] Some(VAR) =` from the text left of
/// `get_ptr_mut` on one line.
fn parse_rust_let(left: &str) -> Option<String> {
    let bytes = left.as_bytes();
    let mut i = 0;
    while i + 2 < bytes.len() {
        let is_let = bytes[i] == b'l'
            && bytes[i + 1] == b'e'
            && bytes[i + 2] == b't'
            && (i == 0 || !is_ident_byte(bytes[i - 1]))
            && (i + 3 >= bytes.len() || !is_ident_byte(bytes[i + 3]));
        if is_let {
            let (first, mut pos) = word_at(left, i + 3);
            let mut word = first;
            if word == "mut" {
                (word, pos) = word_at(left, pos);
            }
            if word == "Some" {
                let rest = left[pos..].trim_start();
                if let Some(inner) = rest.strip_prefix('(') {
                    let (var, end) = word_at(inner, 0);
                    if !var.is_empty() && inner[end..].trim_start().starts_with(')') {
                        return Some(var);
                    }
                }
                return None;
            }
            if !word.is_empty() && left[pos..].trim_start().starts_with('=') {
                return Some(word);
            }
            return None;
        }
        i += 1;
    }
    None
}

/// Parse a match arm `Some(VAR) =>` on one line.
fn parse_rust_some_arm(line: &str) -> Option<String> {
    let some = line.find("Some(")?;
    let (var, end) = word_at(line, some + "Some(".len());
    if var.is_empty() {
        return None;
    }
    let rest = line[end..].trim_start();
    if rest.starts_with(')') && rest[1..].trim_start().starts_with("=>") {
        Some(var)
    } else {
        None
    }
}

fn rust_bindings(
    file: &str,
    functions: &[Function],
    clean_lines: &[&str],
) -> Vec<(String, RustBinding)> {
    let mut bindings = Vec::new();
    let mut occurrences = 0;
    for (index, line) in clean_lines.iter().enumerate() {
        let lineno = index + 1;
        if !line.contains("get_ptr_mut") {
            continue;
        }
        occurrences += 1;
        let owner = function_at(functions, lineno)
            .unwrap_or_else(|| panic!("{file}:{lineno}: get_ptr_mut outside any function"));
        let owner = owner.name.clone();
        let left = line.split("get_ptr_mut").next().expect("split");
        if let Some(var) = parse_rust_let(left).or_else(|| parse_rust_some_arm(line)) {
            bindings.push((owner, RustBinding { var }));
            continue;
        }
        // `match MAP.get_ptr_mut(key) {` with the arm on the next line.
        let mut next = index + 1;
        while next < clean_lines.len() && clean_lines[next].trim().is_empty() {
            next += 1;
        }
        if next < clean_lines.len()
            && let Some(var) = parse_rust_some_arm(clean_lines[next])
        {
            bindings.push((owner, RustBinding { var }));
            continue;
        }
        panic!("{file}:{lineno}: unattributed get_ptr_mut binding: {line}");
    }
    assert_eq!(
        bindings.len(),
        occurrences,
        "{file}: every get_ptr_mut site binds exactly one cell"
    );
    bindings
}

/// Pinned `get_ptr_mut` binding counts per file: a new map-cell site forces
/// an explicit pin update (and lands in the violation scan above).
const RUST_BINDING_COUNTS: &[(&str, usize)] = &[
    ("crates/ebpf/src/main.rs", 12),
    ("crates/ebpf/src/inventory.rs", 2),
    ("crates/ebpf/src/inventory_callers.rs", 2),
    ("crates/ebpf/src/inventory_info.rs", 1),
    ("crates/ebpf/src/journal_roots.rs", 0),
    ("crates/ebpf/src/counter_bank_proof.rs", 0),
    ("crates/ebpf/src/image_bank_proof.rs", 0),
];

#[derive(Debug, PartialEq, Eq)]
enum RustViolation {
    DerefStore,
    CompoundAssign,
    FieldInc,
    FieldStore(String),
    SaturatingUse,
    NonStickyWrite,
}

/// Plain read-modify-write shapes through a `get_ptr_mut` cell `var`.
/// Reads, `counter_add` / `counter_max` / `atomic_*` calls and the sticky
/// `write_volatile(1)` match nothing here.
fn rust_violations(line: &str, var: &str) -> Vec<RustViolation> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let vlen = var.len();
    // `*var =` / `*var <op>=` (deref store back).
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'*' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            let end = j + vlen;
            let is_var = end <= bytes.len()
                && &line[j..end] == var
                && (end >= bytes.len() || !is_ident_byte(bytes[end]));
            if is_var {
                let mut k = end;
                while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                    k += 1;
                }
                let rest = &line[k..];
                if rest.starts_with("+=")
                    || rest.starts_with("-=")
                    || rest.starts_with("*=")
                    || rest.starts_with("/=")
                    || rest.starts_with("%=")
                    || rest.starts_with("<<=")
                    || rest.starts_with(">>=")
                    || rest.starts_with("&=")
                    || rest.starts_with("|=")
                    || rest.starts_with("^=")
                {
                    out.push(RustViolation::CompoundAssign);
                } else if rest.starts_with('=')
                    && !rest.starts_with("==")
                    && !rest.starts_with("=>")
                {
                    out.push(RustViolation::DerefStore);
                }
            }
        }
        i += 1;
    }
    // `(*var).field =` / `(*var).field <op>=`.
    let mut s = 0;
    while let Some(open) = line[s..].find("(*") {
        let base = s + open;
        let mut j = base + 2;
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        let end = j + vlen;
        let is_var = end <= bytes.len()
            && &line[j..end] == var
            && (end >= bytes.len() || !is_ident_byte(bytes[end]));
        if is_var {
            let mut k = end;
            while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                k += 1;
            }
            if k < bytes.len() && bytes[k] == b')' {
                k += 1;
                while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k < bytes.len() && bytes[k] == b'.' {
                    let (field, after) = word_at(line, k + 1);
                    if !field.is_empty() {
                        let rest = line[after..].trim_start();
                        if rest.starts_with("+=") || rest.starts_with("-=") {
                            out.push(RustViolation::FieldInc);
                        } else if rest.starts_with('=')
                            && !rest.starts_with("==")
                            && !rest.starts_with("=>")
                        {
                            out.push(RustViolation::FieldStore(field));
                        }
                    }
                }
            }
        }
        s = base + 1;
    }
    // `saturating_` / `wrapping_` / `checked_` applied to a deref of the cell
    // catches split-line increments the store rules above would miss halves of.
    let derefs = line.contains(&format!("*{var}")) || line.contains(&format!("(*{var}"));
    if derefs
        && (line.contains("saturating_") || line.contains("wrapping_") || line.contains("checked_"))
    {
        out.push(RustViolation::SaturatingUse);
    }
    // Sticky health words are the only plain volatile stores, always `1`.
    if line.contains(&format!("{var}.write_volatile"))
        && !line.contains(&format!("{var}.write_volatile(1)"))
    {
        out.push(RustViolation::NonStickyWrite);
    }
    out
}

#[test]
fn rust_map_cells_have_no_plain_read_modify_write() {
    for (file, expected) in RUST_BINDING_COUNTS {
        let raw = read_source(file);
        let clean = clean_source(&raw);
        let functions = split_functions(&clean, true);
        let lines: Vec<&str> = clean.split('\n').collect();
        let bindings = rust_bindings(file, &functions, &lines);
        assert_eq!(
            bindings.len(),
            *expected,
            "{file}: get_ptr_mut site count changed; review the new site and re-pin"
        );
    }
    let mut violations = Vec::new();
    let mut bindings_total = 0;
    for file in RUST_BPF_FILES {
        let raw = read_source(file);
        let clean = clean_source(&raw);
        let functions = split_functions(&clean, true);
        let lines: Vec<&str> = clean.split('\n').collect();
        let bindings = rust_bindings(file, &functions, &lines);
        bindings_total += bindings.len();
        for (owner, binding) in &bindings {
            let function = function_named(&functions, owner).expect("owner exists");
            for (index, line) in clean.split('\n').enumerate() {
                let lineno = index + 1;
                if lineno < function.header_line || lineno > function.end_line {
                    continue;
                }
                for violation in rust_violations(line, &binding.var) {
                    // The pinned best-effort maximum is judged by its own test.
                    if matches!(violation, RustViolation::FieldStore(_)) {
                        continue;
                    }
                    violations.push(format!(
                        "{file}:{lineno} (fn {owner}, cell `{}`): {violation:?}: {}",
                        binding.var,
                        line.trim()
                    ));
                }
            }
        }
    }
    assert!(
        bindings_total > 0,
        "no get_ptr_mut bindings found; the scan is blind"
    );
    assert!(
        violations.is_empty(),
        "plain read-modify-write of a BPF map cell (use counter_add):\n{}",
        violations.join("\n")
    );
}

#[test]
fn rust_max_ns_best_effort_stays_pinned() {
    // The single allowed plain field store: the ordinary (non-broad)
    // `max_ns` conditional maximum, documented best-effort next to the
    // atomic sums, with the counter-broad sibling using `counter_max`.
    let mut stores = Vec::new();
    for file in RUST_BPF_FILES {
        let raw = read_source(file);
        let clean = clean_source(&raw);
        let functions = split_functions(&clean, true);
        let lines: Vec<&str> = clean.split('\n').collect();
        for (owner, binding) in rust_bindings(file, &functions, &lines) {
            let function = function_named(&functions, &owner).expect("owner exists");
            for (index, line) in lines.iter().enumerate() {
                let lineno = index + 1;
                if lineno < function.header_line || lineno > function.end_line {
                    continue;
                }
                for violation in rust_violations(line, &binding.var) {
                    if let RustViolation::FieldStore(field) = violation {
                        stores.push((file.to_string(), owner.clone(), field, lineno));
                    }
                }
            }
        }
    }
    assert_eq!(
        stores.len(),
        1,
        "exactly one plain field store may exist (max_ns): {stores:?}"
    );
    let (file, owner, field, lineno) = &stores[0];
    assert_eq!(file, "crates/ebpf/src/main.rs");
    assert_eq!(owner, "account_return");
    assert_eq!(field, "max_ns");
    // Shape lines come from the raw source: the cleaner blanks the string
    // inside the cfg attribute.
    let raw = read_source(file);
    let lines: Vec<&str> = raw.split('\n').collect();
    let clean = clean_source(&raw);
    assert!(
        lines[lineno - 3].contains("#[cfg(not(feature = \"counter-broad\"))]"),
        "max_ns store must sit under cfg(not(counter-broad)): {}",
        lines[lineno - 3].trim()
    );
    assert!(
        lines[lineno - 2].contains("if delta >"),
        "max_ns store must be conditional: {}",
        lines[lineno - 2].trim()
    );
    let functions = split_functions(&clean, true);
    let function = function_named(&functions, owner).expect("account_return exists");
    assert!(
        function.text.contains("counter_max"),
        "the counter-broad sibling must use counter_max"
    );
}

/// (file, function, required atomic tokens): every shared map-value counter
/// update names its atomic path, so a regression to a plain increment fails
/// here as well as in the shape scan.
const RUST_ATOMIC_PINS: &[(&str, &str, &[&str])] = &[
    (
        "crates/ebpf/src/inventory.rs",
        "bump_usage_evidence",
        &["counter_add"],
    ),
    (
        "crates/ebpf/src/inventory_callers.rs",
        "bump_evidence",
        &["counter_add"],
    ),
    (
        "crates/ebpf/src/inventory_info.rs",
        "bump_info_evidence",
        &["counter_add"],
    ),
    ("crates/ebpf/src/main.rs", "bump_evidence", &["counter_add"]),
    (
        "crates/ebpf/src/main.rs",
        "bump_discovery_counter",
        &["counter_add"],
    ),
    ("crates/ebpf/src/main.rs", "bump_produced", &["counter_add"]),
    ("crates/ebpf/src/main.rs", "rv_count_add", &["counter_add"]),
    (
        "crates/ebpf/src/main.rs",
        "p11_entry_impl",
        &["counter_add"],
    ),
    (
        "crates/ebpf/src/main.rs",
        "account_return",
        &["counter_add"],
    ),
    (
        "crates/ebpf/src/main.rs",
        "stop_gate_enter",
        &["atomic_xadd", "atomic_cxchg"],
    ),
    (
        "crates/ebpf/src/main.rs",
        "stop_gate_leave",
        &["atomic_xadd"],
    ),
    (
        "crates/ebpf/src/main.rs",
        "counter_add",
        &["atomic_xadd", "atomic_cxchg"],
    ),
    ("crates/ebpf/src/main.rs", "counter_max", &["atomic_cxchg"]),
    (
        "crates/ebpf/src/main.rs",
        "finish_discovery_record",
        &["atomic_cxchg"],
    ),
    (
        "crates/ebpf/src/inventory.rs",
        "mark_usage",
        &["atomic_cxchg"],
    ),
    (
        "crates/ebpf/src/inventory_callers.rs",
        "count_entry",
        &["atomic_xadd"],
    ),
];

#[test]
fn rust_shared_counters_name_their_atomic_path() {
    for (file, name, tokens) in RUST_ATOMIC_PINS {
        let raw = read_source(file);
        let clean = clean_source(&raw);
        let functions = split_functions(&clean, true);
        let function = function_named(&functions, name)
            .unwrap_or_else(|| panic!("{file}: function {name} exists"));
        for token in *tokens {
            assert!(
                function.text.contains(token),
                "{file} fn {name} must use {token}"
            );
        }
    }
}

/// Every native translation unit and its role. LINKED units ship inside the
/// BPF objects `build.rs` links; STANDALONE_PROD units ship as their own
/// objects; STANDALONE_TEST units compile only into test objects; HOST units
/// never compile as BPF (host models and harnesses).
const NATIVE_ROLES: &[(&str, &str)] = &[
    ("counter_bank_proof.c", "LINKED"),
    ("counter_bank_timing.c", "LINKED"),
    ("exec_task.c", "LINKED"),
    ("image_bank_proof.c", "LINKED"),
    ("image_identity.c", "LINKED"),
    ("image_identity_fork.c", "LINKED"),
    ("image_identity_query.c", "LINKED"),
    ("instance_epoch.c", "LINKED"),
    ("journal_marker.c", "LINKED"),
    ("loader_gate.c", "LINKED"),
    ("object_journal.c", "LINKED"),
    ("root_affiliation.c", "LINKED"),
    ("selected_detailed.c", "LINKED"),
    ("selected_detailed_baseline.c", "LINKED"),
    ("task_owner.c", "LINKED"),
    ("member_stop.c", "STANDALONE_PROD"),
    ("prearm_witness.c", "STANDALONE_PROD"),
    ("vma_identity.c", "STANDALONE_TEST"),
    ("uapi_check.c", "STANDALONE_TEST"),
    ("image_bank.c", "HOST"),
    ("image_bank_harness.c", "HOST"),
    ("loader_gate_harness.c", "HOST"),
    ("vma_identity_harness.c", "HOST"),
];

#[test]
fn native_file_roles_are_complete_and_mechanical() {
    let mut found: Vec<String> = std::fs::read_dir(repo_root().join("crates/ebpf/native"))
        .expect("list crates/ebpf/native")
        .map(|entry| {
            entry
                .expect("dir entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name.ends_with(".c"))
        .collect();
    found.sort();
    let mut pinned: Vec<String> = NATIVE_ROLES
        .iter()
        .map(|(name, _)| name.to_string())
        .collect();
    pinned.sort();
    assert_eq!(
        found, pinned,
        "crates/ebpf/native/*.c changed: classify the new unit in NATIVE_ROLES"
    );
    let build = read_source("build.rs");
    for (name, role) in NATIVE_ROLES {
        let unit = name.strip_suffix(".c").expect("suffix");
        match *role {
            "LINKED" => assert!(
                build.contains(&format!("\"{unit}\"")),
                "{name}: LINKED units are named in build.rs native-unit lists"
            ),
            "STANDALONE_PROD" => assert!(
                build.contains(&format!("rerun-if-changed=crates/ebpf/native/{name}")),
                "{name}: STANDALONE_PROD units have their own build function in build.rs"
            ),
            "STANDALONE_TEST" => {
                let driver = read_source("tests/identity_iter_standalone.rs");
                assert!(
                    driver.contains(*name),
                    "{name}: STANDALONE_TEST units are compiled by tests/identity_iter_standalone.rs"
                );
            }
            "HOST" => {
                // Host-only: no BPF program section (maps and license don't run).
                let raw = read_source(&format!("crates/ebpf/native/{name}"));
                let clean = clean_source(&raw);
                for (index, line) in clean.split('\n').enumerate() {
                    let mut rest = line;
                    while let Some(at) = rest.find("SEC(\"") {
                        let after = &rest[at + "SEC(\"".len()..];
                        assert!(
                            after.starts_with(".maps\"") || after.starts_with("license\""),
                            "{name}:{}: HOST units carry no BPF program: {}",
                            index + 1,
                            line.trim()
                        );
                        let step = after.chars().next().map_or(0, |c| c.len_utf8());
                        rest = &after[step..];
                    }
                }
            }
            _ => panic!("unknown role {role}"),
        }
    }
}

struct CHit {
    file: String,
    line: usize,
    function: String,
    base: String,
    text: String,
}

/// Arrow chain (`a->b.c`) immediately before `pos`, spaces stripped, so a
/// copy `out->s.f = entry->s.f` never reads as a self increment.
fn chain_before(line: &str, pos: usize) -> String {
    let bytes = line.as_bytes();
    let mut start = pos;
    while start > 0 && bytes[start - 1].is_ascii_whitespace() {
        start -= 1;
    }
    let end = start;
    while start > 0 && is_ident_byte(bytes[start - 1]) {
        start -= 1;
    }
    if start == end {
        return String::new();
    }
    loop {
        let mut s = start;
        while s > 0 && bytes[s - 1].is_ascii_whitespace() {
            s -= 1;
        }
        if s >= 2 && bytes[s - 2] == b'-' && bytes[s - 1] == b'>' {
            s -= 2;
        } else if s >= 1 && bytes[s - 1] == b'.' {
            if s >= 2 && bytes[s - 2] == b'.' {
                break;
            }
            s -= 1;
        } else {
            break;
        }
        while s > 0 && bytes[s - 1].is_ascii_whitespace() {
            s -= 1;
        }
        let mut t = s;
        while t > 0 && is_ident_byte(bytes[t - 1]) {
            t -= 1;
        }
        if t == s {
            break;
        }
        start = t;
    }
    line[start..end].replace([' ', '\t'], "")
}

/// Byte position of a plain `=` (not `==`, `!=`, `<=`, `>=`, `=>`).
fn find_plain_eq(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'=' {
            let prev = if i > 0 { bytes[i - 1] } else { b' ' };
            let next = if i + 1 < bytes.len() {
                bytes[i + 1]
            } else {
                b' '
            };
            if prev != b'=' && prev != b'!' && prev != b'<' && prev != b'>' && next != b'=' {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn arrow_at(line: &str, pos: usize) -> Option<usize> {
    let bytes = line.as_bytes();
    if pos + 1 < bytes.len() && bytes[pos] == b'-' && bytes[pos + 1] == b'>' {
        Some(2)
    } else if bytes[pos] == b'.' && (pos == 0 || bytes[pos - 1] != b'.') {
        // A single dot (not `..` / `...`).
        if pos + 1 < bytes.len() && bytes[pos + 1] == b'.' {
            None
        } else {
            Some(1)
        }
    } else {
        None
    }
}

/// Plain read-modify-write shapes on C lvalues: `*p +=/-=`, `x->f++`,
/// `x.f +=`, `x->f |=`, spelled-out `*(volatile..)&L = *(volatile..)&L + 1`,
/// and same-location `*p = ... *p` / `b->f = ... b->f`.
fn c_hits_on_line(line: &str) -> Vec<(String, String)> {
    let mut hits = Vec::new();
    let bytes = line.as_bytes();
    // `*base +=` / `*base -=`.
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'*' {
            let (base, end) = word_at(line, i + 1);
            if !base.is_empty() {
                let rest = line[end..].trim_start();
                if rest.starts_with("+=") || rest.starts_with("-=") {
                    hits.push((format!("*{base}"), "deref-compound".to_string()));
                }
            }
        }
        i += 1;
    }
    // `base->field ++/--/+=/-=/*=//=/|=...` and `.field` siblings.
    let mut i = 0;
    while i < bytes.len() {
        if let Some(width) = arrow_at(line, i) {
            let (field, end) = word_at(line, i + width);
            if !field.is_empty() {
                let rest = line[end..].trim_start();
                let is_inc = rest.starts_with("++") || rest.starts_with("--");
                let is_assign = rest.starts_with("+=")
                    || rest.starts_with("-=")
                    || rest.starts_with("*=")
                    || rest.starts_with("/=")
                    || rest.starts_with("|=")
                    || rest.starts_with("&=")
                    || rest.starts_with("^=");
                if is_inc || is_assign {
                    let base = chain_before(line, i);
                    let base = if base.is_empty() {
                        "COMPLEX".to_string()
                    } else {
                        base
                    };
                    hits.push((base, "member-rmw".to_string()));
                }
            }
        }
        i += 1;
    }
    // Spelled-out volatile self increment through the same address.
    if let Some(first) = line.find("*(volatile")
        && let Some(addr) = line[first..].find('&')
    {
        let abs_addr = first + addr + 1;
        let (loc, _) = word_at(line, abs_addr);
        // The location may be `ctl->visits`: extend over `->`/`.` chains.
        let mut full = loc.clone();
        let mut k = abs_addr + loc.len();
        while k < bytes.len() {
            if let Some(width) = arrow_at(line, k) {
                let (next, end) = word_at(line, k + width);
                if next.is_empty() {
                    break;
                }
                full.push_str(&line[k..end]);
                k = end;
            } else {
                break;
            }
        }
        if !full.is_empty()
            && let Some(eq) = line[k..].find('=')
        {
            let rhs = &line[k + eq + 1..];
            if rhs.contains(&full)
                && rhs[rhs.find(&full).expect("contains") + full.len()..]
                    .trim_start()
                    .starts_with('+')
            {
                hits.push((full, "spelled-self-inc".to_string()));
            }
        }
    }
    // Same-location `*p = ... *p` (a deref of the same cell, not a product).
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'*' {
            let (base, end) = word_at(line, i + 1);
            if !base.is_empty() {
                let rest = line[end..].trim_start();
                if let Some(eq) = find_plain_eq(rest) {
                    let rhs = &rest[eq + 1..];
                    let needle = format!("*{base}");
                    let mut found = false;
                    let mut s = 0;
                    while let Some(at) = rhs[s..].find(&needle) {
                        let abs = s + at;
                        let before = if abs > 0 {
                            rhs.as_bytes()[abs - 1]
                        } else {
                            b' '
                        };
                        let after = rhs
                            .as_bytes()
                            .get(abs + needle.len())
                            .copied()
                            .unwrap_or(b' ');
                        if !is_ident_byte(before) && before != b'.' && !is_ident_byte(after) {
                            found = true;
                            break;
                        }
                        s = abs + 1;
                    }
                    if found {
                        hits.push((format!("*{base}"), "deref-self-rmw".to_string()));
                    }
                }
            }
        }
        i += 1;
    }
    // Same-location `base->field = ... base->field` / `.field` sibling.
    let mut i = 0;
    while i < bytes.len() {
        if let Some(width) = arrow_at(line, i) {
            let (field, end) = word_at(line, i + width);
            if !field.is_empty() {
                let rest = line[end..].trim_start();
                if let Some(eq) = find_plain_eq(rest) {
                    let base = chain_before(line, i);
                    if !base.is_empty() {
                        let needle = format!("{base}{}{field}", &line[i..i + width]);
                        let rhs = rest[eq + 1..].replace([' ', '\t'], "");
                        if rhs.contains(&needle) {
                            hits.push((base, "member-self-rmw".to_string()));
                        }
                    }
                }
            }
        }
        i += 1;
    }
    hits
}

fn c_scan_files() -> Vec<CHit> {
    let mut hits = Vec::new();
    let mut scanned = Vec::new();
    for (name, role) in NATIVE_ROLES {
        if *role == "HOST" {
            continue;
        }
        scanned.push(name.to_string());
        let file = format!("crates/ebpf/native/{name}");
        let raw = read_source(&file);
        let clean = clean_source(&raw);
        let functions = split_functions(&clean, false);
        assert!(
            !functions.is_empty() || *name == "uapi_check.c",
            "{file}: no functions found; the splitter is blind"
        );
        for (index, line) in clean.split('\n').enumerate() {
            let lineno = index + 1;
            for (base, kind) in c_hits_on_line(line) {
                let owner = function_at(&functions, lineno)
                    .unwrap_or_else(|| panic!("{file}:{lineno}: RMW hit outside any function"));
                hits.push(CHit {
                    file: file.clone(),
                    line: lineno,
                    function: owner.name.clone(),
                    base,
                    text: format!("{kind}: {}", line.trim()),
                });
            }
        }
    }
    // Headers carry declarations only; any inline code there joins the scan.
    let mut headers: Vec<String> = std::fs::read_dir(repo_root().join("crates/ebpf/native"))
        .expect("list native")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name.ends_with(".h"))
        .collect();
    headers.sort();
    assert!(!headers.is_empty(), "native headers exist");
    for name in &headers {
        let file = format!("crates/ebpf/native/{name}");
        let raw = read_source(&file);
        let clean = clean_source(&raw);
        let functions = split_functions(&clean, false);
        for (index, line) in clean.split('\n').enumerate() {
            let lineno = index + 1;
            for (base, kind) in c_hits_on_line(line) {
                let owner = function_at(&functions, lineno)
                    .map_or_else(|| "<file-scope>".to_string(), |f| f.name.clone());
                hits.push(CHit {
                    file: file.clone(),
                    line: lineno,
                    function: owner,
                    base,
                    text: format!("{kind}: {}", line.trim()),
                });
            }
        }
    }
    assert!(!scanned.is_empty(), "C scan covers BPF units");
    hits
}

/// (file, receiver base, guard, exact hit count): the only plain C
/// increments that may remain, each single-writer by construction.
const C_OWNERSHIP_PINS: &[(&str, &str, &str, usize)] = &[
    (
        "crates/ebpf/native/task_owner.c",
        "owner",
        "TASK_STORAGE_SINGLE_WRITER",
        10,
    ),
    (
        "crates/ebpf/native/object_journal.c",
        "owner",
        "TASK_STORAGE_SINGLE_WRITER",
        1,
    ),
    (
        "crates/ebpf/native/instance_epoch.c",
        "out",
        "RING_OR_STACK_OWNED",
        9,
    ),
];

#[test]
fn native_bpf_counters_have_no_unpinned_plain_rmw() {
    let hits = c_scan_files();
    let mut unpinned = Vec::new();
    let mut counts: BTreeMap<(String, String), usize> = BTreeMap::new();
    for hit in &hits {
        *counts
            .entry((hit.file.clone(), hit.base.clone()))
            .or_insert(0) += 1;
        let pinned = C_OWNERSHIP_PINS
            .iter()
            .any(|(file, base, _, _)| *file == hit.file && *base == hit.base);
        if !pinned {
            unpinned.push(format!(
                "{}:{} (fn {}, `{}`): {}",
                hit.file, hit.line, hit.function, hit.base, hit.text
            ));
        }
    }
    for (file, base, guard, expected) in C_OWNERSHIP_PINS {
        let found = counts
            .get(&(file.to_string(), base.to_string()))
            .copied()
            .unwrap_or(0);
        assert_eq!(
            found, *expected,
            "{file} receiver `{base}` ({guard}): plain-RMW count changed; \
             review the new site and re-pin"
        );
    }
    assert!(
        unpinned.is_empty(),
        "plain read-modify-write of a BPF map value in C (use __sync atomics):\n{}",
        unpinned.join("\n")
    );
}

/// (file, function, required atomic tokens) for every fixed shared-counter
/// site: a regression to a plain increment fails here too.
const C_ATOMIC_PINS: &[(&str, &str, &[&str])] = &[
    (
        "crates/ebpf/native/member_stop.c",
        "ms_count",
        &["__sync_fetch_and_add"],
    ),
    (
        "crates/ebpf/native/selected_detailed.c",
        "p11_selected_bootstrap",
        &["__sync_fetch_and_add"],
    ),
    (
        "crates/ebpf/native/selected_detailed_baseline.c",
        "p11_inventory_image_baseline",
        &["__sync_fetch_and_add"],
    ),
    (
        "crates/ebpf/native/image_bank_proof.c",
        "p11_bank_query_cover",
        &["__sync_fetch_and_add", "__sync_fetch_and_or"],
    ),
    (
        "crates/ebpf/native/prearm_witness.c",
        "pw_walk_one",
        &["pw_add"],
    ),
];

#[test]
fn native_shared_counters_name_their_atomic_path() {
    for (file, name, tokens) in C_ATOMIC_PINS {
        let raw = read_source(file);
        let clean = clean_source(&raw);
        let functions = split_functions(&clean, false);
        let function = function_named(&functions, name)
            .unwrap_or_else(|| panic!("{file}: function {name} exists"));
        for token in *tokens {
            assert!(
                function.text.contains(token),
                "{file} fn {name} must use {token}"
            );
        }
    }
}

fn rust_start_keyed_maps() -> Vec<(String, String)> {
    let mut maps = Vec::new();
    for file in RUST_BPF_FILES {
        let raw = read_source(file);
        let clean = clean_source(&raw);
        for (index, line) in clean.split('\n').enumerate() {
            if !line.contains("HashMap<StartKey,") {
                continue;
            }
            let lineno = index + 1;
            let name = line
                .find("static")
                .and_then(|at| {
                    let (word, _) = word_at(line, at + "static".len());
                    if word.is_empty() { None } else { Some(word) }
                })
                .unwrap_or_else(|| panic!("{file}:{lineno}: StartKey map without a static name"));
            maps.push((file.to_string(), name));
        }
    }
    maps.sort();
    maps
}

fn native_keyed_maps(key_type: &str) -> Vec<(String, String)> {
    let mut maps = Vec::new();
    let mut units: Vec<String> = NATIVE_ROLES
        .iter()
        .map(|(name, _)| name.to_string())
        .collect();
    units.sort();
    for name in &units {
        let file = format!("crates/ebpf/native/{name}");
        let raw = read_source(&file);
        let clean = clean_source(&raw);
        let lines: Vec<&str> = clean.split('\n').collect();
        for (index, line) in lines.iter().enumerate() {
            if !line.contains(&format!("__type(key, struct {key_type})"))
                && !line.contains(&format!("INST_TYPE(key, struct {key_type})"))
                && !line.contains(&format!("__type(key, {key_type})"))
            {
                continue;
            }
            let mut found = None;
            for probe in lines.iter().skip(index).take(5) {
                if let Some(end) = probe.find("SEC(")
                    && let Some(brace) = probe[..end].rfind('}')
                {
                    let (word, _) = word_at(probe, brace + 1);
                    if !word.is_empty() {
                        found = Some(word);
                        break;
                    }
                }
            }
            maps.push((
                file.clone(),
                found.unwrap_or_else(|| panic!("{file}:{}: keyed map without a name", index + 1)),
            ));
        }
    }
    maps.sort();
    maps
}

#[test]
fn start_keyed_maps_are_exactly_the_pinned_set() {
    let mut rust: Vec<String> = rust_start_keyed_maps()
        .iter()
        .map(|(_, name)| name.clone())
        .collect();
    rust.sort();
    assert_eq!(
        rust,
        vec!["EVIDENCE_START", "INFO_START", "OBJECT_START", "START"],
        "Rust StartKey-keyed maps changed; pin the new disposition below"
    );
    let owner: Vec<String> = native_keyed_maps("owner_start_key")
        .iter()
        .map(|(_, name)| name.clone())
        .collect();
    assert_eq!(
        owner,
        vec!["JOURNAL_START"],
        "native owner_start_key maps changed; pin the new disposition below"
    );
    let instance: Vec<String> = native_keyed_maps("instance_start_key")
        .iter()
        .map(|(_, name)| name.clone())
        .collect();
    assert_eq!(
        instance,
        vec!["INSTANCE_START"],
        "native instance_start_key maps changed; pin the new disposition below"
    );
}

fn c_function_body(file: &str, name: &str) -> String {
    let raw = read_source(file);
    let clean = clean_source(&raw);
    let functions = split_functions(&clean, false);
    function_named(&functions, name)
        .unwrap_or_else(|| panic!("{file}: function {name} exists"))
        .text
        .clone()
}

fn rust_function_body(file: &str, name: &str) -> String {
    let raw = read_source(file);
    let clean = clean_source(&raw);
    let functions = split_functions(&clean, true);
    function_named(&functions, name)
        .unwrap_or_else(|| panic!("{file}: function {name} exists"))
        .text
        .clone()
}

#[test]
fn exit_and_exec_roots_both_run_owner_cleanup() {
    // Each root has two cfg legs (default and inventory-only); both must
    // run the mandatory cleanup, so each leg is pinned by its statement
    // shape. A refactor that unifies the legs re-pins here explicitly.
    let legs = [
        (
            "sched_process_exit_impl",
            "let cleanup = unsafe { p11_owner_cleanup() };",
            "let _ = unsafe { p11_owner_cleanup() };",
        ),
        (
            "sched_process_exec_impl",
            "if unsafe { p11_owner_cleanup() } == 1 {",
            "let _ = unsafe { p11_owner_cleanup() };",
        ),
    ];
    for (root, default_leg, inventory_leg) in legs {
        let body = rust_function_body("crates/ebpf/src/main.rs", root);
        assert!(
            body.contains(default_leg),
            "{root} must run the mandatory owner cleanup on its default leg"
        );
        assert!(
            body.contains(inventory_leg),
            "{root} must run the mandatory owner cleanup on its inventory leg"
        );
    }
}

#[test]
fn detailed_start_maps_scrubbed_at_exit_and_exec() {
    // START: the exit/exec cleanup loop retires every live row.
    let cleanup = c_function_body("crates/ebpf/native/task_owner.c", "p11_owner_cleanup");
    assert!(
        cleanup.contains("owner_cleanup_start_callback"),
        "p11_owner_cleanup must sweep live START rows"
    );
    let sweep = c_function_body(
        "crates/ebpf/native/task_owner.c",
        "owner_cleanup_start_callback",
    );
    assert!(
        sweep.contains("remove_start"),
        "the START sweep must retire through remove_start"
    );
    let remove = c_function_body("crates/ebpf/native/task_owner.c", "remove_start");
    assert!(
        remove.contains("owner_map_delete(&START"),
        "remove_start must delete START"
    );
    // OBJECT_START: the subordinate side row retires with START, plus an
    // orphan sweep for rows that outlived their START.
    assert!(
        remove.contains("object_side_for_remove"),
        "remove_start must settle the OBJECT_START side row"
    );
    assert!(
        cleanup.contains("owner_cleanup_orphan_callback"),
        "p11_owner_cleanup must sweep orphaned OBJECT_START rows"
    );
    let orphans = c_function_body(
        "crates/ebpf/native/task_owner.c",
        "owner_cleanup_orphan_callback",
    );
    assert!(
        orphans.contains("owner_map_delete(&OBJECT_START"),
        "the orphan sweep must delete OBJECT_START"
    );
    // JOURNAL_START: every START removal settles (and deletes) its side row.
    assert!(
        remove.contains("p11_journal_settle_prepare"),
        "remove_start must settle JOURNAL_START"
    );
    let settle = c_function_body(
        "crates/ebpf/native/object_journal.c",
        "p11_journal_settle_prepare",
    );
    assert!(
        settle.contains("owner_map_delete(&JOURNAL_START"),
        "the journal settle must delete JOURNAL_START"
    );
    // EVIDENCE_START: the length stash retires with START, exactly like its
    // OBJECT_START sibling, in journal builds only.
    assert!(
        remove.contains("owner_map_delete(&EVIDENCE_START"),
        "remove_start must delete EVIDENCE_START with its START"
    );
    let header = read_source("crates/ebpf/native/task_owner.h");
    assert!(
        header.contains("EVIDENCE_START") && header.contains("P11SCOPE_OBJECT_JOURNAL"),
        "the native EVIDENCE_START extern must exist under P11SCOPE_OBJECT_JOURNAL"
    );
    let main = read_source("crates/ebpf/src/main.rs");
    let map_line = main
        .split('\n')
        .position(|line| line.contains("static EVIDENCE_START"))
        .expect("the Rust EVIDENCE_START map exists");
    let above: Vec<&str> = main.split('\n').collect();
    assert!(
        above[map_line.saturating_sub(4)..map_line]
            .iter()
            .any(|line| line.contains("p11scope_journal_roots")),
        "the Rust EVIDENCE_START map must stay journal-gated"
    );
}

#[test]
fn info_start_residual_stays_pinned() {
    // INFO_START (FULL inventory only) is the one thread-keyed per-call map
    // with no exit/exec scrub: the inventory object has no per-call cleanup
    // loop, and sweeping the endpoint domain needs its own design (verifier
    // budgets on old-kernel inventory loads). Traffic is cold provider-info
    // calls, degradation is counted (INFO_EVIDENCE_INSERT_FAILURES), and
    // same-key re-entry plus TID reuse heal rows. This pin fails if a scrub
    // appears (flip it to SCRUBBED with evidence) or the map goes away.
    for root in ["sched_process_exit_impl", "sched_process_exec_impl"] {
        let body = rust_function_body("crates/ebpf/src/main.rs", root);
        assert!(
            !body.contains("INFO_START"),
            "{root} gained INFO_START handling: flip the residual pin to SCRUBBED"
        );
    }
    let native = read_source("crates/ebpf/native/task_owner.c");
    assert!(
        !native.contains("INFO_START"),
        "task_owner.c gained INFO_START handling: flip the residual pin to SCRUBBED"
    );
    let maps = rust_start_keyed_maps();
    assert!(
        maps.iter().any(|(_, name)| name == "INFO_START"),
        "INFO_START is gone: drop the residual pin"
    );
}

#[test]
fn instance_start_lru_self_reclaim_stays_pinned() {
    // INSTANCE_START is LRU_HASH by design: rows orphaned by calls that
    // never return are reclaimed by the kernel, and an evicted live entry
    // reads as absent at return, which never joins. If the map ever stops
    // being LRU, it joins the scrub class above.
    let raw = read_source("crates/ebpf/native/instance_epoch.c");
    let clean = clean_source(&raw);
    let lines: Vec<&str> = clean.split('\n').collect();
    let def = lines
        .iter()
        .position(|line| line.contains("} INSTANCE_START"))
        .expect("the INSTANCE_START map exists");
    assert!(
        lines[def.saturating_sub(8)..def]
            .iter()
            .any(|line| line.contains("type, 9")),
        "INSTANCE_START must stay LRU_HASH (type 9); a plain hash joins the scrub class"
    );
    let finish = c_function_body("crates/ebpf/native/instance_epoch.c", "p11_instance_return");
    assert!(
        finish.contains("inst_map_delete(&INSTANCE_START"),
        "the return half must consume its INSTANCE_START entry"
    );
    assert!(
        finish.contains("if (!entry)"),
        "the return half must stay absent-safe (evicted rows never join)"
    );
}
