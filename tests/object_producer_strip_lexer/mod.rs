//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: tests/object_producer_activation.rs
//!
//! Rust-prose strip lexer for static code-token pins. Lives outside the
//! binary's ratchet row; included via `mod`.

/// Length of the raw string literal opening at `i` (`r`, `br` or `cr`
/// prefix, any hash count), or `None` when position `i` does not open
/// one. The prefix counts only outside identifiers, and a raw
/// identifier (`r#foo`) is not a string start. The literal closes at
/// the first quote followed by at least the opening hash count and
/// consumes exactly that many hashes — a further `#` is a new token,
/// never part of the string (backslashes are literal inside); an
/// unterminated literal runs to end of input, so the pin fails closed.
pub(crate) fn raw_string_len(bytes: &[u8], i: usize) -> Option<usize> {
    let ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut j = i;
    if (bytes.get(j) == Some(&b'b') || bytes.get(j) == Some(&b'c'))
        && bytes.get(j + 1) == Some(&b'r')
    {
        if i > 0 && ident(bytes[i - 1]) {
            return None;
        }
        j += 1;
    }
    if bytes.get(j) != Some(&b'r') {
        return None;
    }
    if j == i && i > 0 && ident(bytes[i - 1]) {
        return None;
    }
    j += 1;
    let mut hashes = 0;
    while bytes.get(j) == Some(&b'#') {
        hashes += 1;
        j += 1;
    }
    if bytes.get(j) != Some(&b'"') {
        return None;
    }
    j += 1;
    while j < bytes.len() {
        if bytes[j] == b'"' {
            let mut k = j + 1;
            let mut seen = 0;
            while bytes.get(k) == Some(&b'#') {
                seen += 1;
                k += 1;
            }
            if seen >= hashes {
                return Some(j + 1 + hashes - i);
            }
        }
        j += 1;
    }
    Some(bytes.len() - i)
}

/// Strip Rust line comments, (nested) block comments, string literals
/// (plain, byte, C, raw, raw byte and raw C forms) and character
/// literals, so static pins count code tokens — never prose. A `'`
/// only opens a character literal when exactly one plain character or
/// escape plus the closing quote follows, so lifetimes survive; raw
/// strings lex by delimiter count, so their content (quotes, comment
/// markers, prose naming an adapter) never counts as code.
pub(crate) fn strip_rust_prose(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut i = 0;
    while i < bytes.len() {
        let rest = &bytes[i..];
        if rest.starts_with(b"//") {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if rest.starts_with(b"/*") {
            let mut depth = 0;
            while i < bytes.len() {
                if bytes[i..].starts_with(b"/*") {
                    depth += 1;
                    i += 2;
                } else if bytes[i..].starts_with(b"*/") {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
        } else if let Some(len) = raw_string_len(bytes, i) {
            i += len;
            out.push(' ');
        } else if bytes[i] == b'"' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 2;
                } else {
                    i += 1;
                    if bytes[i - 1] == b'"' {
                        break;
                    }
                }
            }
            out.push(' ');
        } else if bytes[i] == b'\'' {
            let mut j = i + 1;
            if bytes.get(j) == Some(&b'\\') {
                j += 1;
                if bytes.get(j) == Some(&b'u') {
                    j += 1;
                    if bytes.get(j) == Some(&b'{') {
                        j += 1;
                        while j < bytes.len() && bytes[j] != b'}' && bytes[j] != b'\n' {
                            j += 1;
                        }
                        if bytes.get(j) == Some(&b'}') {
                            j += 1;
                        }
                    }
                } else if j < bytes.len() && bytes[j] != b'\n' {
                    j += 1;
                }
            } else if j < bytes.len() && bytes[j] != b'\'' && bytes[j] != b'\n' {
                j += 1;
            }
            if j > i + 1 && bytes.get(j) == Some(&b'\'') {
                i = j + 1;
                out.push(' ');
            } else {
                out.push('\'');
                i += 1;
            }
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}
