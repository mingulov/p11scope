//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Minimal C tokenizer plus top-level function splitting for the native
//! atomicity scanner. Comments and string contents never become code
//! tokens; preproc lines are harvested for macro definitions and then
//! skipped so every branch of a conditional is analyzed.

use std::collections::BTreeSet;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokKind {
    Ident,
    Number,
    Str,
    Char,
    Punct,
}

#[derive(Clone, Debug)]
pub struct Tok {
    pub line: usize,
    pub kind: TokKind,
    pub text: String,
}

impl Tok {
    pub fn is_ident(&self, name: &str) -> bool {
        self.kind == TokKind::Ident && self.text == name
    }
    pub fn is_punct(&self, text: &str) -> bool {
        self.kind == TokKind::Punct && self.text == text
    }
}

const MULTI_PUNCT: &[&str] = &[
    "->", "++", "--", "<<=", ">>=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "==", "!=",
    "<=", ">=", "&&", "||", "<<", ">>", "...", "##",
];

fn is_ident_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_'
}

fn is_ident_continue(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// Join backslash-newline continuations, tracking physical lines.
fn logical_lines(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut start_line = 1usize;
    let mut line = 1usize;
    let mut chars = text.chars().peekable();
    let mut fresh = true;
    while let Some(ch) = chars.next() {
        if fresh {
            start_line = line;
            fresh = false;
        }
        if ch == '\\' && chars.peek() == Some(&'\n') {
            chars.next();
            line += 1;
            continue;
        }
        if ch == '\n' {
            out.push((start_line, std::mem::take(&mut current)));
            line += 1;
            fresh = true;
            continue;
        }
        current.push(ch);
    }
    if !current.is_empty() {
        out.push((start_line, current));
    }
    out
}

#[derive(Clone, Debug)]
pub struct MacroDef {
    pub name: String,
    pub params: Option<Vec<String>>,
    pub body: String,
}

#[derive(Clone, Debug)]
pub struct Preproc {
    pub macros: Vec<MacroDef>,
    pub code_lines: Vec<(usize, String)>,
    pub if0_lines: Vec<usize>,
}

pub fn split_preproc(text: &str) -> Preproc {
    let mut macros = Vec::new();
    let mut code_lines = Vec::new();
    let mut if0_lines = Vec::new();
    for (line, content) in logical_lines(text) {
        let trimmed = content.trim_start();
        if !trimmed.starts_with('#') {
            code_lines.push((line, content));
            continue;
        }
        let directive = trimmed[1..].trim_start();
        if let Some(rest) = directive.strip_prefix("define")
            && (rest.is_empty() || rest.starts_with([' ', '\t', '(']))
        {
            let rest = rest.trim_start();
            let name_end = rest
                .find(|ch: char| !(is_ident_start(ch as u8) || ch.is_ascii_digit()))
                .unwrap_or(rest.len());
            let name = rest[..name_end].to_string();
            // Function-like requires `(` IMMEDIATELY after the name:
            // `#define FOO (1)` is object-like with a paren body.
            if let Some(param_list) = rest[name_end..].strip_prefix('(') {
                // Function-like macro: params up to the matching paren.
                let mut depth = 1;
                let mut end = None;
                for (index, ch) in param_list.char_indices() {
                    if ch == '(' {
                        depth += 1;
                    } else if ch == ')' {
                        depth -= 1;
                        if depth == 0 {
                            end = Some(index);
                            break;
                        }
                    }
                }
                if let Some(end) = end {
                    let params: Vec<String> = param_list[..end]
                        .split(',')
                        .map(|param| param.trim().to_string())
                        .filter(|param| !param.is_empty())
                        .collect();
                    macros.push(MacroDef {
                        name,
                        params: Some(params),
                        body: param_list[end + 1..].trim().to_string(),
                    });
                    continue;
                }
            }
            macros.push(MacroDef {
                name,
                params: None,
                body: rest[name_end..].trim().to_string(),
            });
            continue;
        }
        if let Some(condition) = directive.strip_prefix("if")
            && condition.trim() == "0"
        {
            if0_lines.push(line);
        }
        // All other directives (including every conditional branch) are
        // skipped: every branch body is analyzed as ordinary code.
    }
    Preproc {
        macros,
        code_lines,
        if0_lines,
    }
}

pub fn tokenize_lines(code_lines: &[(usize, String)]) -> Vec<Tok> {
    let mut tokens = Vec::new();
    let mut in_block_comment = false;
    for (line, content) in code_lines {
        let bytes = content.as_bytes();
        let mut index = 0;
        while index < bytes.len() {
            if in_block_comment {
                if index + 1 < bytes.len() && bytes[index] == b'*' && bytes[index + 1] == b'/' {
                    in_block_comment = false;
                    index += 2;
                } else {
                    index += 1;
                }
                continue;
            }
            let byte = bytes[index];
            if byte == b'/' && index + 1 < bytes.len() && bytes[index + 1] == b'/' {
                break;
            }
            if byte == b'/' && index + 1 < bytes.len() && bytes[index + 1] == b'*' {
                in_block_comment = true;
                index += 2;
                continue;
            }
            if byte.is_ascii_whitespace() {
                index += 1;
                continue;
            }
            if byte == b'"' {
                let mut end = index + 1;
                while end < bytes.len() {
                    if bytes[end] == b'\\' {
                        end += 2;
                        continue;
                    }
                    end += 1;
                    if bytes[end - 1] == b'"' {
                        break;
                    }
                }
                tokens.push(Tok {
                    line: *line,
                    kind: TokKind::Str,
                    text: content[index..end.min(content.len())].to_string(),
                });
                index = end;
                continue;
            }
            if byte == b'\'' {
                let mut end = index + 1;
                while end < bytes.len() {
                    if bytes[end] == b'\\' {
                        end += 2;
                        continue;
                    }
                    end += 1;
                    if bytes[end - 1] == b'\'' {
                        break;
                    }
                }
                tokens.push(Tok {
                    line: *line,
                    kind: TokKind::Char,
                    text: content[index..end.min(content.len())].to_string(),
                });
                index = end;
                continue;
            }
            if is_ident_start(byte) {
                let mut end = index + 1;
                while end < bytes.len() && is_ident_continue(bytes[end]) {
                    end += 1;
                }
                tokens.push(Tok {
                    line: *line,
                    kind: TokKind::Ident,
                    text: content[index..end].to_string(),
                });
                index = end;
                continue;
            }
            if byte.is_ascii_digit()
                || (byte == b'.' && index + 1 < bytes.len() && bytes[index + 1].is_ascii_digit())
            {
                let mut end = index + 1;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric()
                        || bytes[end] == b'.'
                        || bytes[end] == b'_'
                        || bytes[end] == b'\'')
                {
                    end += 1;
                }
                // A leading `.5` float keeps its dot; member access never
                // starts a token, so treat a bare leading dot as punct.
                if byte == b'.' && content[index..end].starts_with(|ch: char| ch.is_ascii_digit()) {
                    tokens.push(Tok {
                        line: *line,
                        kind: TokKind::Number,
                        text: content[index..end].to_string(),
                    });
                } else if byte == b'.' {
                    tokens.push(Tok {
                        line: *line,
                        kind: TokKind::Punct,
                        text: ".".to_string(),
                    });
                    index += 1;
                    continue;
                } else {
                    tokens.push(Tok {
                        line: *line,
                        kind: TokKind::Number,
                        text: content[index..end].to_string(),
                    });
                }
                index = end;
                continue;
            }
            let rest = &content[index..];
            let mut matched: Option<&str> = None;
            for punct in MULTI_PUNCT {
                if rest.starts_with(punct) {
                    matched = Some(punct);
                    break;
                }
            }
            if let Some(punct) = matched {
                tokens.push(Tok {
                    line: *line,
                    kind: TokKind::Punct,
                    text: punct.to_string(),
                });
                index += punct.len();
                continue;
            }
            tokens.push(Tok {
                line: *line,
                kind: TokKind::Punct,
                text: content[index..index + 1].to_string(),
            });
            index += 1;
        }
    }
    tokens
}

#[derive(Clone, Debug)]
pub struct CFunction<'a> {
    pub name: String,
    pub params: Vec<Option<String>>,
    pub body: &'a [Tok],
    pub is_static: bool,
    pub returns_pointer: bool,
}

/// Find the match of an opener at `open` (exclusive end index).
pub fn match_forward(tokens: &[Tok], open: usize, opener: &str, closer: &str) -> Option<usize> {
    let mut depth = 0;
    for (offset, token) in tokens[open..].iter().enumerate() {
        if token.is_punct(opener) {
            depth += 1;
        } else if token.is_punct(closer) {
            depth -= 1;
            if depth == 0 {
                return Some(open + offset);
            }
        }
    }
    None
}

/// Split top-level comma-separated ranges.
pub fn split_top_commas(tokens: &[Tok]) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut depth_paren = 0;
    let mut depth_brack = 0;
    let mut depth_brace = 0;
    let mut start = 0;
    for (index, token) in tokens.iter().enumerate() {
        match token.text.as_str() {
            "(" => depth_paren += 1,
            ")" => depth_paren -= 1,
            "[" => depth_brack += 1,
            "]" => depth_brack -= 1,
            "{" => depth_brace += 1,
            "}" => depth_brace -= 1,
            "," if depth_paren == 0 && depth_brack == 0 && depth_brace == 0 => {
                ranges.push((start, index));
                start = index + 1;
            }
            _ => {}
        }
    }
    ranges.push((start, tokens.len()));
    ranges
}

/// Top-level function definitions plus the set of depth-0 brace blocks
/// that are NOT functions (struct/union/enum bodies, initializers).
pub struct TopLevel<'a> {
    pub functions: Vec<CFunction<'a>>,
    /// (line, up to 4 preceding tokens) for every unclaimed depth-0 `{`.
    pub unclaimed_braces: Vec<(usize, Vec<String>)>,
}

pub fn split_functions(tokens: &[Tok]) -> TopLevel<'_> {
    let mut functions = Vec::new();
    let mut unclaimed_braces = Vec::new();
    let mut index = 0;
    let mut depth = 0;
    let mut segment_start = 0;
    while index < tokens.len() {
        let token = &tokens[index];
        if token.is_punct("{") {
            if depth == 0 {
                // Classify this depth-0 brace: function body, struct-ish
                // body, or initializer.
                let prefix = &tokens[segment_start..index];
                if let Some(func) = try_function(prefix, tokens, index) {
                    let close = match_forward(tokens, index, "{", "}")
                        .unwrap_or_else(|| panic!("unbalanced fn {}", func.0));
                    functions.push(CFunction {
                        name: func.0,
                        params: func.1,
                        body: &tokens[index + 1..close],
                        is_static: func.2,
                        returns_pointer: func.3,
                    });
                    index = close + 1;
                    segment_start = index;
                    continue;
                }
                let preceding: Vec<String> = tokens[..index]
                    .iter()
                    .filter(|tok| tok.kind != TokKind::Str)
                    .rev()
                    .take(4)
                    .map(|tok| tok.text.clone())
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect();
                unclaimed_braces.push((token.line, preceding));
                let close = match_forward(tokens, index, "{", "}")
                    .unwrap_or(tokens.len().saturating_sub(1));
                index = close + 1;
                segment_start = index;
                continue;
            }
            depth += 1;
        } else if token.is_punct("}") {
            if depth == 0 {
                segment_start = index + 1;
            } else {
                depth -= 1;
            }
        } else if token.is_punct(";") && depth == 0 {
            segment_start = index + 1;
        }
        index += 1;
    }
    TopLevel {
        functions,
        unclaimed_braces,
    }
}

/// Remove `__attribute__((...))` / `__declspec(...)` groups from a
/// declaration head, wherever they sit. Only these names are stripped:
/// any other paren group still rejects the definition.
fn strip_attribute_groups(tokens: &[Tok]) -> Vec<Tok> {
    let mut out = Vec::with_capacity(tokens.len());
    let mut index = 0;
    while index < tokens.len() {
        if tokens[index].kind == TokKind::Ident
            && matches!(
                tokens[index].text.as_str(),
                "__attribute__" | "__attribute" | "__declspec"
            )
            && tokens.get(index + 1).is_some_and(|next| next.is_punct("("))
            && let Some(close) = match_forward(tokens, index + 1, "(", ")")
        {
            index = close + 1;
            continue;
        }
        out.push(tokens[index].clone());
        index += 1;
    }
    out
}

/// Try to read `prefix` as `... name(params)` with attributes allowed
/// between `)` and the body brace. Returns
/// (name, params, is_static, returns_pointer).
fn try_function(
    prefix: &[Tok],
    tokens: &[Tok],
    brace: usize,
) -> Option<(String, Vec<Option<String>>, bool, bool)> {
    // Walk back over `__attribute__((...))` groups between `)` and `{`.
    let mut end = prefix.len();
    while end >= 2 && prefix[end - 1].is_punct(")") {
        // Find the matching opener of this trailing group.
        let mut scan = end - 1;
        let mut depth = 0;
        while scan > 0 {
            if prefix[scan].is_punct(")") {
                depth += 1;
            } else if prefix[scan].is_punct("(") {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            scan -= 1;
        }
        if depth != 0 || scan == 0 {
            return None;
        }
        if prefix[scan - 1].kind == TokKind::Ident
            && (prefix[scan - 1].text == "__attribute__" || prefix[scan - 1].text == "__declspec")
        {
            end = scan - 1;
            continue;
        }
        break;
    }
    if end == 0 || !prefix[end - 1].is_punct(")") {
        return None;
    }
    // Match the parameter paren.
    let mut scan = end - 1;
    let mut depth = 0;
    while scan > 0 || prefix.get(scan).is_some_and(|tok| tok.is_punct("(")) {
        if prefix[scan].is_punct(")") {
            depth += 1;
        } else if prefix[scan].is_punct("(") {
            depth -= 1;
            if depth == 0 {
                break;
            }
        }
        if scan == 0 {
            break;
        }
        scan -= 1;
    }
    if !prefix[scan].is_punct("(") {
        return None;
    }
    let open_paren = scan;
    if open_paren == 0 {
        return None;
    }
    let name_tok = &prefix[open_paren - 1];
    if name_tok.kind != TokKind::Ident {
        return None;
    }
    // Reject calls and keywords: the name must be preceded by a
    // declaration prefix (types/qualifiers), not `(`/`,`/`=`/`return`.
    // Attribute groups (`SEC("...")`, `__attribute__((...))`) are
    // stripped wherever they sit: leading (section macros) or mid-head
    // (`static INLINE __attribute__((unused)) u32 name`).
    let head_owned;
    let mut head: &[Tok] = &prefix[..open_paren - 1];
    if head.iter().any(|tok| tok.is_punct("(")) {
        head_owned = strip_attribute_groups(head);
        head = &head_owned;
    }
    loop {
        if head.len() >= 2
            && head[0].kind == TokKind::Ident
            && head[1].is_punct("(")
            && let Some(close) = match_forward(head, 1, "(", ")")
        {
            head = &head[close + 1..];
            continue;
        }
        break;
    }
    if head.is_empty() {
        return None;
    }
    if head
        .iter()
        .any(|tok| tok.is_punct(";") || tok.is_punct("=") || tok.is_punct("(") || tok.is_punct(")"))
    {
        // Initializers and calls cannot precede a definition.
        // (`=` also excludes `} NAME = ...`.)
        return None;
    }
    let name = name_tok.text.clone();
    if matches!(
        name.as_str(),
        "if" | "while" | "for" | "switch" | "return" | "sizeof" | "typeof"
    ) {
        return None;
    }
    let params_tokens = &prefix[open_paren + 1..end - 1];
    let mut params = Vec::new();
    for (start, finish) in split_top_commas(params_tokens) {
        params.push(param_name(&params_tokens[start..finish]));
    }
    let is_static = head.iter().any(|tok| tok.is_ident("static"));
    let returns_pointer = head.iter().any(|tok| tok.is_punct("*"));
    let _ = (tokens, brace);
    Some((name, params, is_static, returns_pointer))
}

/// Last identifier of a parameter declarator, if any.
fn param_name(tokens: &[Tok]) -> Option<String> {
    // Function-pointer parameter `long (*cb)(u32, void *)`: the name sits
    // inside the first paren group.
    let mut index = 0;
    while index < tokens.len() {
        if tokens[index].is_punct("(")
            && let Some(close) = match_forward(tokens, index, "(", ")")
        {
            for inner in &tokens[index + 1..close] {
                if inner.kind == TokKind::Ident && inner.text != "void" {
                    // Skip `*` siblings: the name follows them.
                    return Some(inner.text.clone());
                }
            }
            index = close + 1;
            continue;
        }
        index += 1;
    }
    tokens
        .iter()
        .rev()
        .find(|tok| tok.kind == TokKind::Ident)
        .filter(|tok| tok.text != "void")
        .map(|tok| tok.text.clone())
}

/// BPF helper-pointer bindings: `... (*name)(...) = (void *)NNN;`.
/// Returns (name, number); a non-constant initializer yields None for
/// the number so the pin test fails loudly instead of silently
/// dropping an unmodeled indirection.
pub fn extract_helpers(tokens: &[Tok]) -> Vec<(String, Option<u64>)> {
    // Every `;`-terminated run at any brace depth (file scope or body),
    // unsplit inside parens/brackets. Call-shaped `(*cb)(args)` runs
    // carry no `=` after the parameter group and never match.
    let mut out = Vec::new();
    let mut depth_paren = 0;
    let mut depth_brack = 0;
    let mut start = 0;
    let mut index = 0;
    while index < tokens.len() {
        match tokens[index].text.as_str() {
            "(" => depth_paren += 1,
            ")" => depth_paren -= 1,
            "[" => depth_brack += 1,
            "]" => depth_brack -= 1,
            ";" if depth_paren == 0 && depth_brack == 0 => {
                if let Some(binding) = helper_binding(&tokens[start..index]) {
                    out.push(binding);
                }
                start = index + 1;
            }
            _ => {}
        }
        index += 1;
    }
    out
}

fn helper_binding(segment: &[Tok]) -> Option<(String, Option<u64>)> {
    // `(` `*` name `)` `(` ... `)` `=` init
    let mut index = 0;
    while index + 3 < segment.len() {
        if segment[index].is_punct("(")
            && segment[index + 1].is_punct("*")
            && segment[index + 2].kind == TokKind::Ident
            && segment[index + 3].is_punct(")")
            && segment.get(index + 4).is_some_and(|tok| tok.is_punct("("))
        {
            break;
        }
        index += 1;
    }
    if index + 3 >= segment.len() {
        return None;
    }
    let name = segment[index + 2].text.clone();
    let close = match_forward(segment, index + 4, "(", ")")?;
    // The initializer `=` must IMMEDIATELY follow the parameter group:
    // anything else (`;`, `)`, `{`) is a declaration, a parameter or a
    // call, and borrowing a later `=` would misread following code.
    if segment.get(close + 1).is_none_or(|tok| !tok.is_punct("=")) {
        return None;
    }
    let init = &segment[close + 2..];
    // Constant form: `=` `(` type `*` `)` NUMBER.
    let mut numbers = init
        .iter()
        .filter(|tok| tok.kind == TokKind::Number)
        .collect::<Vec<_>>();
    if numbers.len() == 1
        && let Ok(number) = numbers.pop().unwrap().text.parse::<u64>()
    {
        return Some((name, Some(number)));
    }
    Some((name, None))
}

/// Identifier mentions in a token range, excluding member names after
/// `.`/`->` and excluding callee positions is the caller's job.
pub fn mentioned_idents(tokens: &[Tok]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut previous_member = false;
    for token in tokens {
        if token.kind != TokKind::Ident {
            previous_member = token.is_punct(".") || token.is_punct("->");
            continue;
        }
        if previous_member {
            previous_member = false;
            continue;
        }
        out.insert(token.text.clone());
    }
    out
}
