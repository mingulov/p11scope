//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Lexical inputs for the D4 direct-callee tripwire.

use std::collections::BTreeSet;

/// Keywords the callee extractor skips (never calls).
const KEYWORDS: &[&str] = &[
    "if", "else", "for", "while", "loop", "match", "return", "break", "continue", "in", "impl",
    "fn", "struct", "enum", "mod", "use", "const", "static", "let", "mut", "ref", "move", "where",
    "as", "dyn", "crate", "self", "super", "true", "false", "async", "await", "try", "union",
    "unsafe", "extern", "pub", "type", "trait",
];

/// Blank comments, strings, chars and attributes (length
/// preserving): checks read code only, never prose.
pub(super) fn strip_prose(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = bytes.to_vec();
    let mut index = 0;
    let blank = |out: &mut Vec<u8>, from: usize, upto: usize| {
        for slot in &mut out[from..upto] {
            if *slot != b'\n' {
                *slot = b' ';
            }
        }
    };
    while index < bytes.len() {
        let rest = &bytes[index..];
        if rest.starts_with(b"//") {
            let end = rest
                .iter()
                .position(|b| *b == b'\n')
                .map_or(rest.len(), |p| p + 1);
            blank(&mut out, index, index + end);
            index += end;
        } else if rest.starts_with(b"/*") {
            let mut end = 2;
            let mut depth = 1;
            while index + end < bytes.len() && depth > 0 {
                if bytes[index + end..].starts_with(b"/*") {
                    depth += 1;
                    end += 2;
                } else if bytes[index + end..].starts_with(b"*/") {
                    depth -= 1;
                    end += 2;
                } else {
                    end += 1;
                }
            }
            blank(&mut out, index, index + end);
            index += end;
        } else if rest[0] == b'r'
            && rest.len() > 1
            && (rest[1] == b'"' || rest[1] == b'#')
            && rest[1..]
                .iter()
                .find(|b| **b != b'#')
                .is_some_and(|b| *b == b'"')
        {
            let mut hashes = 0;
            while rest.len() > 1 + hashes && rest[1 + hashes] == b'#' {
                hashes += 1;
            }
            let mut end = 1 + hashes + 1;
            let closer: Vec<u8> = std::iter::once(b'"')
                .chain(std::iter::repeat_n(b'#', hashes))
                .collect();
            while index + end < bytes.len() && !bytes[index + end..].starts_with(&closer) {
                end += 1;
            }
            end = (end + closer.len()).min(bytes.len() - index);
            blank(&mut out, index, index + end);
            index += end;
        } else if rest[0] == b'"' {
            let mut end = 1;
            while index + end < bytes.len() {
                if bytes[index + end] == b'\\' {
                    end += 2;
                } else if bytes[index + end] == b'"' {
                    end += 1;
                    break;
                } else {
                    end += 1;
                }
            }
            blank(&mut out, index, index + end);
            index += end;
        } else if rest[0] == b'\'' && rest.len() > 2 && (rest[1] == b'\\' || rest[2] == b'\'') {
            let end = if rest[1] == b'\\' {
                rest.iter().position(|b| *b == b'\'').map_or(2, |p| p + 1)
            } else {
                3
            };
            blank(&mut out, index, index + end);
            index += end;
        } else if rest[0] == b'#' && rest.len() > 1 && rest[1] == b'[' {
            let mut end = 2;
            let mut depth = 1;
            while index + end < bytes.len() && depth > 0 {
                if bytes[index + end] == b'[' {
                    depth += 1;
                } else if bytes[index + end] == b']' {
                    depth -= 1;
                }
                end += 1;
            }
            blank(&mut out, index, index + end);
            index += end;
        } else {
            index += 1;
        }
    }
    String::from_utf8(out).expect("blanking preserves UTF-8 boundaries")
}

/// Lowercase-starting identifiers followed by `(` (skipping an
/// optional turbofish): every direct call text can name.
/// Uppercase names (constructors, variants, types) never match;
/// macros (`name!`) never match; keywords are excluded.
pub(super) fn callee_names(stripped: &str) -> BTreeSet<String> {
    let bytes = stripped.as_bytes();
    let mut names = BTreeSet::new();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte.is_ascii_lowercase() || byte == b'_' {
            let start = index;
            while index < bytes.len()
                && (bytes[index].is_ascii_alphanumeric() || bytes[index] == b'_')
            {
                index += 1;
            }
            let name = &stripped[start..index];
            let mut cursor = index;
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            if cursor < bytes.len() && bytes[cursor] == b'<' {
                let mut depth = 0;
                while cursor < bytes.len() {
                    if bytes[cursor] == b'<' {
                        depth += 1;
                    } else if bytes[cursor] == b'>' {
                        depth -= 1;
                        if depth == 0 {
                            cursor += 1;
                            break;
                        }
                    }
                    cursor += 1;
                }
                while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                    cursor += 1;
                }
            }
            if cursor < bytes.len()
                && bytes[cursor] == b'('
                && name != "_"
                && !KEYWORDS.contains(&name)
            {
                names.insert(name.to_string());
            }
        } else if byte.is_ascii_alphanumeric() {
            // Skip uppercase-led (or digit-led) identifiers whole:
            // matching mid-identifier tails would invent calls.
            while index < bytes.len()
                && (bytes[index].is_ascii_alphanumeric() || bytes[index] == b'_')
            {
                index += 1;
            }
        } else {
            index += 1;
        }
    }
    names
}
