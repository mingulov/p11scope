
/// The Rust ABI constants must equal the `#define`s in
/// `crates/ebpf/native/vma_identity.h`; the C compiler pins the struct
/// shapes with `_Static_assert`, this test pins the shared scalars.
#[test]
fn c_header_records_match() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let header = std::fs::read_to_string(root.join("crates/ebpf/native/vma_identity.h"))
        .expect("read vma_identity.h");
    let define = |name: &str| -> String {
        header
            .lines()
            .find_map(|line| {
                let rest = line.strip_prefix("#define")?.trim();
                let (key, value) = rest.split_once(char::is_whitespace)?;
                (key == name).then(|| value.trim().to_string())
            })
            .unwrap_or_else(|| panic!("{name} missing from vma_identity.h"))
    };
    let digits = |name: &str| {
        define(name)
            .trim_end_matches(['U', 'u', 'L', 'l'])
            .to_string()
    };
    let hex = |name: &str| {
        let value = digits(name);
        u64::from_str_radix(value.trim_start_matches("0x").trim_start_matches("0X"), 16)
            .unwrap_or_else(|_| panic!("{name}={value} is not hex"))
    };
    let dec = |name: &str| {
        let value = digits(name);
        value
            .parse::<u64>()
            .unwrap_or_else(|_| panic!("{name}={value} is not a number"))
    };
    assert_eq!(hex("P11_IDENT_MAGIC"), u64::from(RECORD_MAGIC));
    assert_eq!(dec("P11_IDENT_VERSION"), u64::from(RECORD_VERSION));
    assert_eq!(dec("P11_IDENT_RECORD_LEN"), RECORD_LEN as u64);
    assert_eq!(dec("P11_IDENT_KIND_VMA"), u64::from(KIND_VMA));
    assert_eq!(dec("P11_IDENT_KIND_ANCHOR"), u64::from(KIND_ANCHOR));
    assert_eq!(dec("P11_IDENT_KIND_END"), u64::from(KIND_END));
    assert_eq!(hex("P11_IDENT_NONE"), u64::from(VERDICT_NONE));
    assert_eq!(dec("P11_IDENT_ANCHOR_OK"), u64::from(ANCHOR_OK));
    assert_eq!(dec("P11_IDENT_ANCHOR_DUP"), u64::from(ANCHOR_DUP));
    assert_eq!(dec("P11_IDENT_ANCHOR_FULL"), u64::from(ANCHOR_FULL));
    assert_eq!(
        dec("P11_IDENT_ANCHOR_BAD_SHAPE"),
        u64::from(ANCHOR_BAD_SHAPE)
    );
    assert_eq!(dec("P11_IDENT_ANCHOR_CONFLICT"), u64::from(ANCHOR_CONFLICT));
    assert_eq!(dec("P11_IDENT_ANCHOR_SLOTS"), u64::from(ANCHOR_SLOTS));
    assert_eq!(dec("P11_IDENT_ANCHOR_STRIDE"), ANCHOR_STRIDE);
    assert_eq!(dec("P11_IDENT_PAGE"), PAGE_GRANULE);
    assert_eq!(dec("P11_IDENT_SCOPE_WORDS"), SCOPE_WORDS as u64);
    assert_eq!(dec("P11_IDENT_F_WRONLY"), 16);
    assert_eq!(dec("P11_IDENT_F_MMAPABLE"), 1024);
}

/// Structural I6: `AnchorMaps` implements no leak trait — no
/// `Debug`, no `Display`, no `Serialize`, however derived, manual, or
/// renamed. Ambiguity-based negative assertions: if the handle
/// implemented the probed trait, both impls below would apply and this
/// function would fail to compile. (Liveness is proven by experiment:
/// adding any of these impls breaks the build; see the round-1 report.)
#[test]
fn anchor_maps_implements_no_leak_traits() {
    struct Probe;
    trait AmbiguousIfDebug<T> {
        fn probe() {}
    }
    impl<T: ?Sized> AmbiguousIfDebug<()> for T {}
    impl<T: ?Sized + std::fmt::Debug> AmbiguousIfDebug<Probe> for T {}
    <AnchorMaps as AmbiguousIfDebug<_>>::probe();

    trait AmbiguousIfDisplay<T> {
        fn probe() {}
    }
    impl<T: ?Sized> AmbiguousIfDisplay<()> for T {}
    impl<T: ?Sized + std::fmt::Display> AmbiguousIfDisplay<Probe> for T {}
    <AnchorMaps as AmbiguousIfDisplay<_>>::probe();

    trait AmbiguousIfSerialize<T> {
        fn probe() {}
    }
    impl<T: ?Sized> AmbiguousIfSerialize<()> for T {}
    impl<T: ?Sized + serde::Serialize> AmbiguousIfSerialize<Probe> for T {}
    <AnchorMaps as AmbiguousIfSerialize<_>>::probe();
}

/// Whether `text` mentions `word` as a whole C identifier — `addr`
/// matches `addr` and `*addr`, never `my_addr`.
fn mentions_word(text: &str, word: &str) -> bool {
    let mut rest = text;
    while let Some(found) = rest.find(word) {
        let boundary = |side: Option<char>| side.is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
        let before = rest[..found].chars().next_back();
        let after = rest[found + word.len()..].chars().next();
        if boundary(before) && boundary(after) {
            return true;
        }
        rest = &rest[found + word.len()..];
    }
    false
}

/// Byte index of a plain or compound `=` assignment in `code` (`=`,
/// `+=`, `<<=` … count; `==`, `!=`, `<=`, `>=` never do), or `None`.
/// `<<=`/`>>=` assign (the `=` follows a second shift chevron);
/// `<=`/`>=` compare.
fn find_assignment(code: &str) -> Option<usize> {
    let bytes = code.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'=' {
            let prev = if index > 0 { bytes[index - 1] } else { b' ' };
            let prev_prev = if index > 1 { bytes[index - 2] } else { b' ' };
            let next = bytes.get(index + 1).copied().unwrap_or(b' ');
            if next == b'=' || prev == b'=' || prev == b'!' {
                // `==`, `!=`: never an assignment.
            } else if prev == b'<' || prev == b'>' {
                // `<<=` / `>>=` assign; `<=` / `>=` compare.
                if prev_prev == prev {
                    return Some(index);
                }
            } else {
                return Some(index);
            }
        }
        index += 1;
    }
    None
}

/// Remove `&ident` (address-of) tokens from `expr`, never binary
/// `&` (bitwise and) or `&&` (logical and):
/// `p11_map_lookup(&anchors, &addr)` passes stack pointers as keys,
/// not the inode address itself, so the result is not inode-derived
/// — while `~0ULL & addr` computes with the address and stays
/// tainted. A `&` is address-of only in unary position (expression
/// start, or after `(`, `,`, `=`, or another operator — never after
/// an operand: identifier, number, `)`, `]`, a second `&`, or a
/// postfix `++`/`--`), with an identifier after it (whitespace
/// allowed).
fn strip_address_of(expr: &str) -> String {
    let chars: Vec<char> = expr.chars().collect();
    let mut out = String::with_capacity(expr.len());
    let mut index = 0;
    while index < chars.len() {
        if chars[index] == '&' && chars.get(index + 1) != Some(&'&') {
            let mut back = index;
            while back > 0 && chars[back - 1].is_whitespace() {
                back -= 1;
            }
            let prev = if back > 0 {
                Some(chars[back - 1])
            } else {
                None
            };
            // A trailing `++`/`--` is a postfix operand (`mask-- &
            // addr` computes with the address), never a unary slot.
            let postfix = prev.is_some_and(|c| {
                (c == '+' || c == '-')
                    && back
                        .checked_sub(2)
                        .and_then(|at| chars.get(at))
                        .is_some_and(|before| *before == c)
            });
            let unary = !postfix
                && prev.is_none_or(|c| {
                    !(c.is_alphanumeric() || c == '_' || c == ')' || c == ']' || c == '&')
                });
            let mut fwd = index + 1;
            while fwd < chars.len() && chars[fwd].is_whitespace() {
                fwd += 1;
            }
            let next_ident = chars
                .get(fwd)
                .is_some_and(|c| c.is_alphabetic() || *c == '_');
            if unary && next_ident {
                let mut end = fwd + 1;
                while end < chars.len() && (chars[end].is_alphanumeric() || chars[end] == '_') {
                    end += 1;
                }
                index = end;
                out.push(' ');
                continue;
            }
        }
        out.push(chars[index]);
        index += 1;
    }
    out
}

fn expr_is_tainted(expr: &str, tainted: &BTreeSet<String>) -> bool {
    let value = strip_address_of(expr);
    tainted.iter().any(|var| mentions_word(&value, var))
}

/// Strip C block comments (`/*…*/`, multi-line aware), line comments
/// (`//…`), and string/char literal contents from `text`, blanking
/// them to spaces (newlines kept) so byte offsets and line numbers
/// survive. What remains is code shape. A single lexer pass keeps
/// comment markers inside strings (and vice versa) from confusing
/// each other. C block comments do not nest. A char literal keeps a
/// `0` placeholder operand (same length): without it `-'x' & addr`
/// would blank into a false unary-`&` shape and lose its taint.
/// Before all of that, translation phase 2 runs file-wide: a
/// backslash immediately before a newline is deleted (operands,
/// comments, and strings alike), so `mask-\<newline>-` reads as
/// the `mask--` operand the compiler sees. Spliced lines merge --
/// line numbers past a splice differ from the raw text, exactly as
/// they do for the compiler.
/// Translation phase 2, single-pass (sol-F2 fix-forward): a
/// backslash immediately before a newline (`\n` or `\r\n`) is
/// deleted with the newline, scanning strictly left to right.
/// Already-emitted chars are never rescanned, so a `\\`+CRLF+LF
/// sequence cannot cascade the way chained `replace` calls did
/// (which commented out a live statement — silence on
/// compiler-valid code). Byte-level: only ASCII is removed.
fn unsplice_phase2(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\' {
            if bytes.get(index + 1) == Some(&b'\n') {
                index += 2;
                continue;
            }
            if bytes.get(index + 1) == Some(&b'\r') && bytes.get(index + 2) == Some(&b'\n') {
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    out
}

fn strip_c_noise(text: &str) -> String {
    let spliced = unsplice_phase2(text.as_bytes());
    let bytes = spliced.as_slice();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        let next = bytes.get(index + 1).copied().unwrap_or(0);
        if byte == b'/' && next == b'/' {
            while index < bytes.len() && bytes[index] != b'\n' {
                out.push(b' ');
                index += 1;
            }
            continue;
        }
        if byte == b'/' && next == b'*' {
            out.push(b' ');
            out.push(b' ');
            index += 2;
            while index < bytes.len()
                && !(bytes[index] == b'*' && bytes.get(index + 1) == Some(&b'/'))
            {
                out.push(if bytes[index] == b'\n' { b'\n' } else { b' ' });
                index += 1;
            }
            if index < bytes.len() {
                out.push(b' ');
                out.push(b' ');
                index += 2;
            }
            continue;
        }
        if byte == b'"' || byte == b'\'' {
            let quote = byte;
            // A char literal is an operand: keep a `0` placeholder
            // so neighbors still read operand-shaped after blanking.
            out.push(if quote == b'\'' { b'0' } else { b' ' });
            index += 1;
            while index < bytes.len() && bytes[index] != quote {
                if bytes[index] == b'\\' {
                    out.push(b' ');
                    index += 1;
                    if index < bytes.len() {
                        out.push(if bytes[index] == b'\n' { b'\n' } else { b' ' });
                        index += 1;
                    }
                    continue;
                }
                out.push(if bytes[index] == b'\n' { b'\n' } else { b' ' });
                index += 1;
            }
            if index < bytes.len() {
                out.push(b' ');
                index += 1;
            }
            continue;
        }
        out.push(byte);
        index += 1;
    }
    String::from_utf8(out).expect("blanking keeps UTF-8 boundaries")
}

/// Whether `name` is a plain C variable name (no operators, no member
/// access, no dereference).
fn is_plain_c_var(name: &str) -> bool {
    !name.is_empty() && name.chars().all(|c| c.is_alphanumeric() || c == '_')
}

/// Strip one fully-wrapping paren pair from `text` (`(x)` → `x`,
/// `((x))` → `(x)`), or return it unchanged. Only strips when the
/// open paren at index 0 matches the final close — `(a) + (b)`
/// stays put. Callers loop for nested pairs.
fn strip_wrapping_parens(text: &str) -> &str {
    let bytes = text.as_bytes();
    if bytes.first() != Some(&b'(') || bytes.last() != Some(&b')') {
        return text;
    }
    let mut depth = 0i32;
    for (offset, byte) in bytes.iter().enumerate() {
        match byte {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return if offset == bytes.len() - 1 {
                        &text[1..bytes.len() - 1]
                    } else {
                        text
                    };
                }
            }
            _ => {}
        }
    }
    text
}

/// Audit one C function body: no `emit(...)` argument (checked at its
/// call site, against the taint set at that point) carries an
/// inode-derived value, and no `record.<field>` store takes one.
/// Taint sources (sticky, never cleared): `addr` (the inode pointer),
/// `old` (the slot cell's stored address), `f_inode` (the inode field
/// itself). Transfers (assignments across intermediates, `P11_READ`
/// as `dst = src`) and emit checks run in chunk-offset order over
/// `;`-separated statements, so same-line (`start = addr;
/// emit(...)`) and split-line (`start =` / `addr;`) layouts taint
/// before the check; plain `=` with a clean rhs clears non-source
/// variables, whose value was replaced, while compound `<op>=` keeps
/// taint when either side is tainted (it reads the old value).
/// Through-deref stores (`*p = …`, including paren-wrapped
/// `(*p)` / `*(...)` and unbraced-control-prefixed `if (...) *p`
/// spellings) of tainted values fail unless the statement is the
/// exact bookkeeping allowlist (`*slot_cell = addr`); `record.*`
/// stores (bare or paren-wrapped) feed `seq_write` and are
/// checked; `p.f`, `p->f`, `a[i]` stores stay map/struct writes
/// outside the envelope (with wrapper functions and
/// inter-procedural flows -- all pin-backstopped; see the test
/// docs).
fn audit_c_chunk(chunk: &str, path: &str) -> Result<(), String> {
    const SOURCES: [&str; 3] = ["addr", "old", "f_inode"];
    // The only through-deref store of a tainted value the audit
    // allows, exactly: `*slot_cell = addr` installs the slot's
    // observed address into the kernel map (never into a record).
    // Compared on trimmed statement text — reformatting the line
    // fails loudly.
    const DEREF_ALLOWLIST: [&str; 1] = ["*slot_cell = addr"];
    let clean = strip_c_noise(chunk);
    let bytes = clean.as_bytes();
    // Every `emit(` call's byte range and argument text, balanced
    // across wrapped lines. (The `emit` definition itself matches
    // too; its parameter list carries no tainted value.)
    let mut calls: Vec<(usize, usize, String)> = Vec::new();
    let mut at = 0;
    while let Some(found) = clean[at..].find("emit(") {
        let start = at + found;
        let mut depth = 0usize;
        let mut end = None;
        for (offset, byte) in bytes[start..].iter().enumerate() {
            match byte {
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(start + offset);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(close) = end else {
            return Err(format!("{path}: unbalanced emit( in chunk"));
        };
        calls.push((start, close, clean[start..=close].to_string()));
        at = close + 1;
    }
    let in_call = |offset: usize| calls.iter().any(|(s, e, _)| offset > *s && offset < *e);
    // Statements at paren-depth-0 `;` (a `for (;;)` header never
    // splits), each with its chunk offset.
    let mut statements: Vec<(usize, &str)> = Vec::new();
    let mut depth = 0i32;
    let mut stmt_start = 0;
    for (offset, byte) in bytes.iter().enumerate() {
        match byte {
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            b';' if depth == 0 => {
                statements.push((stmt_start, &clean[stmt_start..offset]));
                stmt_start = offset + 1;
            }
            _ => {}
        }
    }
    statements.push((stmt_start, &clean[stmt_start..]));
    enum Event {
        Read {
            offset: usize,
            dst: String,
            src: String,
        },
        Assign {
            offset: usize,
            lhs: String,
            rhs: String,
            stmt: String,
        },
        Emit {
            offset: usize,
            args: String,
        },
    }
    let offset_of = |event: &Event| match event {
        Event::Read { offset, .. } | Event::Assign { offset, .. } | Event::Emit { offset, .. } => {
            *offset
        }
    };
    let mut events: Vec<Event> = Vec::new();
    for (start, _, args) in &calls {
        events.push(Event::Emit {
            offset: *start,
            args: args.clone(),
        });
    }
    for (stmt_start, text) in &statements {
        let mut rest = *text;
        let mut rest_off = *stmt_start;
        while let Some(found) = rest.find("P11_READ(") {
            // Balance from the call's open paren; split dst/src at
            // the first top-level comma.
            let call_off = rest_off + found;
            let mut paren = 0i32;
            let mut comma = None;
            let mut close = None;
            for (offset, byte) in rest[found..].bytes().enumerate() {
                match byte {
                    b'(' => paren += 1,
                    b',' if paren == 1 && comma.is_none() => comma = Some(found + offset),
                    b')' => {
                        paren -= 1;
                        if paren == 0 {
                            close = Some(found + offset);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let (Some(comma), Some(close)) = (comma, close) else {
                return Err(format!("{path}: unbalanced P11_READ( in chunk"));
            };
            if !in_call(call_off) {
                events.push(Event::Read {
                    offset: call_off,
                    dst: rest[found + "P11_READ(".len()..comma].to_string(),
                    src: rest[comma + 1..close].to_string(),
                });
            }
            rest = &rest[close + 1..];
            rest_off += close + 1;
        }
        // Assignments, first `=` per fragment (chained `x = y = …`
        // fragments recurse so every target transfers).
        let mut frag = *text;
        let mut frag_off = *stmt_start;
        while let Some(eq) = find_assignment(frag) {
            let (lhs, rhs) = frag.split_at(eq);
            let rhs = &rhs[1..];
            let eq_off = frag_off + eq;
            if !in_call(eq_off) {
                events.push(Event::Assign {
                    offset: eq_off,
                    lhs: lhs.to_string(),
                    rhs: rhs.to_string(),
                    stmt: text.trim().to_string(),
                });
            }
            frag = rhs;
            frag_off = eq_off + 1;
        }
    }
    events.sort_by_key(offset_of);
    let mut tainted: BTreeSet<String> = SOURCES.iter().map(|name| name.to_string()).collect();
    for event in events {
        match event {
            Event::Emit { args, .. } => {
                for forbidden in ["addr", "inode"] {
                    if args.contains(forbidden) {
                        return Err(format!(
                            "{path}: emit(...) argument names {forbidden:?}: {args}"
                        ));
                    }
                }
                for var in &tainted {
                    if mentions_word(&args, var) {
                        return Err(format!(
                            "{path}: emit(...) argument carries tainted {var:?}: {args}"
                        ));
                    }
                }
            }
            Event::Read { dst, src, .. } => {
                let dst = dst.trim();
                if !is_plain_c_var(dst) {
                    continue;
                }
                if expr_is_tainted(&src, &tainted) {
                    tainted.insert(dst.to_string());
                } else if !SOURCES.contains(&dst) {
                    tainted.remove(dst);
                }
            }
            Event::Assign { lhs, rhs, stmt, .. } => {
                // The assignment target: text after the last
                // structural character (a statement can open with
                // `}`/`{` from control flow before its assignment,
                // e.g. `}\n *slot_cell = addr`), with fully-wrapping
                // paren pairs stripped — `(record.start)`,
                // `(*pp)`, and `(start)` audit exactly like the
                // bare spellings instead of vanishing into an
                // empty target. Never split on parens: that
                // erased every wrapped lhs before the sink
                // checks.
                // Split off control-flow/call prefixes: `{`, `}`, and
                // `,` always cut; `(` cuts only when it never closes
                // inside the lhs (`if (x = …`) — a balanced wrap
                // (`(record.start)`) stays for unwrapping below.
                let lhs_bytes = lhs.as_bytes();
                let mut cut = 0;
                let mut opens: Vec<usize> = Vec::new();
                for (index, byte) in lhs_bytes.iter().enumerate() {
                    match byte {
                        b'{' | b'}' | b',' => {
                            cut = index + 1;
                            opens.clear();
                        }
                        b'(' => opens.push(index),
                        b')' => {
                            opens.pop();
                        }
                        _ => {}
                    }
                }
                if let Some(unmatched) = opens.last() {
                    cut = cut.max(unmatched + 1);
                }
                // A balanced `(...)` group that opens away from the cut
                // after a condition/call suffix (`if (1)start`,
                // `if (ok) *pp`) is a control-flow prefix, not the
                // target: cut after its close, or the prefix either
                // glues onto the name or trips the `*`-skip below and
                // the store vanishes. Wraps (`(` AT the cut),
                // deref operands (`(` after `*`), and anything else
                // keep their existing handling.
                // Whether the loop below cut a control-flow prefix:
                // a store under unbraced `if` may never execute, so
                // it propagates taint but never kills it (breaker
                // micro-fix B3b). Braced kills cut at `{`/`}` above
                // and never set this flag.
                let mut prefix_cut = false;
                loop {
                    let rest = &lhs[cut..];
                    let stripped = rest.trim_start();
                    let Some(first) = stripped.as_bytes().first() else {
                        break;
                    };
                    if *first == b'(' {
                        break;
                    }
                    let base = cut + (rest.len() - stripped.len());
                    let Some(rel) = lhs[base..].find('(') else {
                        break;
                    };
                    let open = base + rel;
                    let suffix = lhs[..open].trim_end().chars().next_back();
                    let is_suffix = suffix
                        .is_some_and(|c| c.is_alphanumeric() || c == '_' || c == ']' || c == ')');
                    if !is_suffix {
                        break;
                    }
                    let mut depth = 1i32;
                    let mut close = None;
                    for (offset, byte) in lhs.as_bytes()[open + 1..].iter().enumerate() {
                        match byte {
                            b'(' => depth += 1,
                            b')' => {
                                depth -= 1;
                                if depth == 0 {
                                    close = Some(open + 1 + offset);
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                    let Some(close) = close else { break };
                    // A call-in-deref target (`*f() = addr`) ends at
                    // the close: only a control-flow prefix has a
                    // target after it, so cut only when non-whitespace
                    // follows (breaker micro-fix B1).
                    if lhs[close + 1..].trim_start().is_empty() {
                        break;
                    }
                    cut = close + 1;
                    prefix_cut = true;
                }
                let core = lhs[cut..].trim();
                let mut unwrapped = strip_wrapping_parens(core);
                loop {
                    let narrower = strip_wrapping_parens(unwrapped.trim());
                    if narrower.len() == unwrapped.trim().len() {
                        break;
                    }
                    unwrapped = narrower;
                }
                let deop = unwrapped
                    .trim_end_matches(['+', '-', '*', '/', '%', '&', '|', '^', '<', '>'])
                    .trim();
                let compound = deop != unwrapped.trim();
                // A compound operator sits outside the parens
                // (`(x) += …`): unwrap once more past it.
                let mut target = strip_wrapping_parens(deop);
                loop {
                    let narrower = strip_wrapping_parens(target.trim());
                    if narrower.len() == target.trim().len() {
                        break;
                    }
                    target = narrower;
                }
                let target = target.trim();
                if target.contains("record.") || target.contains("record->") {
                    if expr_is_tainted(&rhs, &tainted) {
                        return Err(format!(
                            "{path}: record field store of tainted value: {stmt}"
                        ));
                    }
                    continue;
                }
                if target.starts_with('*') {
                    let stmt_core = stmt.rsplit(['{', '}']).next().unwrap_or(&stmt).trim();
                    if expr_is_tainted(&rhs, &tainted) && !DEREF_ALLOWLIST.contains(&stmt_core) {
                        return Err(format!(
                            "{path}: through-deref store of tainted value: {stmt}"
                        ));
                    }
                    continue;
                }
                if target.contains(['*', '.', '[']) || target.contains("->") {
                    continue;
                }
                let Some(name) = target.split_whitespace().next_back() else {
                    continue;
                };
                if !is_plain_c_var(name) {
                    continue;
                }
                let rhs_tainted = expr_is_tainted(&rhs, &tainted);
                if compound {
                    if rhs_tainted || tainted.contains(name) {
                        tainted.insert(name.to_string());
                    } else if !SOURCES.contains(&name) {
                        tainted.remove(name);
                    }
                } else if rhs_tainted {
                    tainted.insert(name.to_string());
                } else if !SOURCES.contains(&name) && !prefix_cut {
                    tainted.remove(name);
                }
            }
        }
    }
    Ok(())
}

/// Audit one identity C source for record-leak shape, per function:
/// every `seq_write` call passes the ABI record struct, and no
/// `emit(...)` argument carries an inode-derived value — tracked by a
/// taint analysis over assignments ([`audit_c_chunk`]), so `start =
/// addr` before an `emit(..., start, ...)` fails even though the
/// argument text is clean. Returns the rejection reason instead of
/// panicking so mutation proofs can assert rejection. The analysis is
/// intra-procedural and alias-insensitive by design; the object digest
/// pin stays as the complementary tripwire for anything it cannot see.
fn audit_identity_c_source(source: &str, path: &str) -> Result<(), String> {
    // Comment/string-blind throughout: braces and `seq_write` tokens
    // inside comments or literals must shape neither the chunking
    // nor the checks.
    let clean = strip_c_noise(source);
    for (number, line) in clean.lines().enumerate() {
        if line.contains("seq_write(seq") && !line.contains("&record") {
            return Err(format!("{path}:{} seq_write must pass &record", number + 1));
        }
    }
    // Per-function chunks at top-level closing braces, so taint never
    // leaks across functions (C nests no functions; maps and structs
    // close with `};`).
    let mut chunks: Vec<String> = Vec::new();
    let mut current = String::new();
    for line in clean.lines() {
        current.push_str(line);
        current.push('\n');
        if line == "}" {
            chunks.push(std::mem::take(&mut current));
        }
    }
    chunks.push(current);
    for chunk in &chunks {
        audit_c_chunk(chunk, path)?;
    }
    Ok(())
}
