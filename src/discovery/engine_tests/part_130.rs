
#[test]
fn custody_occurrence_audit_fails_closed() {
    // Per-occurrence rule (fix11): each `Xxx::new` is classified on its
    // own program, enclosure, and forward chain. A guard on one
    // constructor never blesses another one in the same statement;
    // only an inline plain allowlisted literal is Other.
    let bare_lines = |text: &str| {
        custody_classify_file(text)
            .bare
            .iter()
            .map(|(line, _, _)| *line)
            .collect::<Vec<_>>()
    };
    let split_lines = |text: &str| {
        custody_classify_file(text)
            .splits
            .iter()
            .map(|(line, _)| *line)
            .collect::<Vec<_>>()
    };
    // Allowlisted literals (any path spelling: basename decides), with
    // or without a spawn on the chain: always Other, never an orphan.
    for program in ["gcc", "cc", "true", "/usr/bin/gcc"] {
        for tail in [".status().unwrap();", ".spawn().unwrap();"] {
            let code = format!("let c = Command::new({program:?}){tail}");
            let found = custody_classify_file(&code);
            assert_eq!(found.other, 1, "allowlisted {program:?} is Other: {code}");
            assert!(found.bare.is_empty(), "no bare: {code}");
            assert!(found.splits.is_empty(), "no splits: {code}");
            assert!(found.guarded.is_empty(), "no guarded: {code}");
            assert_eq!(found.waited, 0, "no waited: {code}");
        }
    }
    // `::`-leading paths normalize to the recognized set.
    let found = custody_classify_file("let c = ::std::process::Command::new(\"true\");");
    assert_eq!(found.other, 1, "leading-:: path is recognized");
    // Sleep family, wrappers, and unknown programs are never Other.
    for program in [
        "sleep",
        "/bin/sleep",
        "/usr/bin/sh",
        "bash",
        "dash",
        "env",
        "unshare",
        "/bin/cat",
        "cp",
        "/nonexistent-sleeper-xyz",
    ] {
        let code = format!("let c = Command::new({program:?}).spawn().unwrap();");
        assert_eq!(bare_lines(&code), [1], "never Other: {code}");
    }
    // A `Command::new` inside a string is not a program.
    let found = custody_classify_file("let s = \"Command::new(\\\"sleep\\\")\";");
    assert!(found.bare.is_empty() && found.splits.is_empty());
    assert!(found.guarded.is_empty() && found.other == 0 && found.waited == 0);
    assert!(custody_new_occurrences("let f = Command::newton(x);").is_empty());
    // Split form: the literal lives on the next line, the spawn below.
    assert_eq!(
        bare_lines("let c = Command::new(\n\"sh\"\n).spawn().unwrap();"),
        [1]
    );
    // Variables, calls, constructed names, and ref-to-literal never
    // resolve: only a bare inline literal is Other-eligible.
    for arg in [
        "&sleeper",
        "self.dir.path().join(\"x\")",
        "format!(\"sl{}\", \"eep\")",
        "std::env::current_exe().unwrap()",
        "&\"sleep\"",
    ] {
        let code = format!("let c = Command::new({arg}).spawn().unwrap();");
        assert_eq!(bare_lines(&code), [1], "Unresolved: {code}");
    }
    assert_eq!(
        bare_lines("let c = Command::new::<PathBuf>(p).spawn();"),
        [1]
    );
    assert_eq!(
        custody_new_occurrences("let v = Vec::<u8>::new();").len(),
        1
    );
    assert_eq!(
        bare_lines("let c = Command :: new (\"sleep\").spawn();"),
        [1]
    );
    // F1: two constructors in one statement, one guarded. The guard
    // blesses only its own occurrence; the sibling stays bare.
    assert_eq!(
        bare_lines(
            "let t = (ParkedSleep::spawn_unparked(Command::new(\"sleep\")), \
             Command::new(\"sleep\").spawn().unwrap());"
        ),
        [1]
    );
    // F1 alias twin: an aliased constructor is never recognized, even
    // with a literal program (no import resolution: fail closed).
    let found = custody_classify_file(
        "let t = (ParkedSleep::spawn_unparked(std::process::Command::new(&binary)), \
         P11ReviewCommand::new(\"sleep\").arg(\"600\").spawn().unwrap());",
    );
    assert_eq!(found.guarded, [1]);
    assert_eq!(found.bare.len(), 1);
    // Healthy twin: both constructors guarded, nothing bare.
    let found = custody_classify_file(
        "let t = (ParkedSleep::spawn_unparked(Command::new(\"sleep\")), \
         ShWrappedSleep::spawn(Command::new(\"sh\")));",
    );
    assert_eq!(found.guarded, [1, 1]);
    assert!(found.bare.is_empty() && found.splits.is_empty());
    // F2: const resolution is deleted. Every identifier program is
    // Unresolved, even with exactly one literal definition in scope.
    assert_eq!(
        bare_lines("const TOOL: &str = \"gcc\";\nlet c = Command::new(TOOL).spawn();"),
        [2]
    );
    assert_eq!(bare_lines("let c = Command::new(m::TOOL).spawn();"), [1]);
    // Raw and byte strings are never literals.
    assert_eq!(bare_lines("let c = Command::new(r\"sleep\").spawn();"), [1]);
    assert_eq!(
        bare_lines("let c = Command::new(br\"sleep\").spawn();"),
        [1]
    );
    assert_eq!(bare_lines("let c = Command::new(b\"sleep\").spawn();"), [1]);
    // A byte/C raw string never desynchronizes the scan: the
    // occurrence after it is still classified.
    for prefix in ["br", "cr"] {
        let code =
            format!("let _raw = {prefix}#\"x \" y\"#;\nlet c = Command::new(\"sleep\").spawn();");
        assert_eq!(bare_lines(&code), [2], "no desync after {prefix}#\"...\"#");
    }
    // Enclosure: a guard call blesses its own occurrence, on one line
    // or split across lines; a non-guard caller blesses nothing.
    let found = custody_classify_file(
        "let mut heavy = ParkedSleep::spawn_unparked(\n    Command::new(&binary),\n);",
    );
    assert_eq!(found.guarded, [2]);
    assert_eq!(
        bare_lines("let c = foo(Command::new(\"sleep\").spawn().unwrap());"),
        [1]
    );
    // Bare `Child`/`Children` name the local guards; a qualified
    // `process::Child` is the std type and blesses nothing.
    let found = custody_classify_file("let g = Children(Command::new(\"s\").spawn().unwrap());");
    assert_eq!(found.guarded, [1]);
    assert_eq!(
        bare_lines("let c = process::Child(Command::new(\"s\").spawn().unwrap());"),
        [1]
    );
    assert!(custody_caller_is_guard("ParkedSleep::spawn_unparked"));
    assert!(custody_caller_is_guard("Children"));
    assert!(custody_caller_is_guard("Child"));
    assert!(!custody_caller_is_guard("process::Child"));
    assert!(!custody_caller_is_guard("std::process::Child"));
    assert!(!custody_caller_is_guard("mycrate::Children"));
    assert!(!custody_caller_is_guard("map"));
    assert!(!custody_caller_is_guard("MyChildGuard"));
    // Inline waits (spawn-consuming or spawn-free) need no custody:
    // no `Child` persists past the chain.
    for tail in [".output().unwrap();", ".status().unwrap();"] {
        let code = format!("let out = Command::new(\"sh\"){tail}");
        let found = custody_classify_file(&code);
        assert_eq!(found.waited, 1, "inline wait: {code}");
        assert!(found.bare.is_empty() && found.splits.is_empty());
    }
    for tail in [".spawn()?.wait();", ".spawn()?.wait_with_output();"] {
        let code = format!("let st = Command::new(\"sleep\"){tail}");
        let found = custody_classify_file(&code);
        assert_eq!(found.waited, 1, "spawn-then-wait: {code}");
        assert!(found.bare.is_empty() && found.splits.is_empty());
    }
    // Fixture `spawn(a, b)` and `scope.spawn(||)` have arguments and
    // are never process spawns; turbofish spawns never match.
    for code in [
        "harness.source().spawn(pid, 1);",
        "scope.spawn(|| work());",
        "c.spawn::<T>();",
    ] {
        let found = custody_classify_file(code);
        assert!(found.bare.is_empty(), "not a spawn: {code}");
        assert!(found.splits.is_empty(), "not a spawn: {code}");
    }
    // Non-`Command` constructors without a spawn are inert (`Vec::new`
    // and friends); with a spawn they are complete unguarded sites.
    let found = custody_classify_file("let v = Vec::new();\nlet s = String::new();");
    assert!(found.bare.is_empty() && found.splits.is_empty());
    assert!(found.guarded.is_empty() && found.other == 0 && found.waited == 0);
    assert_eq!(bare_lines("let v = Vec::new().spawn();"), [1]);
    // Unrecognized `Command`-suffixed paths fail closed: spawn-bearing
    // shapes are bare (the orphan backstop covers the rest).
    assert!(bare_lines("let c = mycrate::Command::new(\"gcc\").status();").is_empty());
    assert_eq!(
        bare_lines("let c = mycrate::Command::new(\"sleep\").spawn();"),
        [1]
    );
    // A zero-arg `.spawn()` no constructor chain covers is an orphan
    // split, even across lines (`.spawn ()` included).
    assert_eq!(split_lines("let c = make();\nc.spawn().unwrap();"), [2]);
    assert_eq!(split_lines("let c = make();\nc.spawn ();"), [2]);
    // Multi-argument constructors stop the chain scan at the right
    // closing paren.
    assert_eq!(bare_lines("let v = Foo::new(a, b).spawn();"), [1]);
    // Malformed input fails closed, never skips.
    assert_eq!(split_lines("let c = Command::new(\"sleep\""), [1]);
    // F2: occurrence keys carry column and constructor token. Two
    // bare constructors on one line share the line but never the
    // column; the token names the constructor path, so an alias at
    // an exempted column still mismatches.
    let bare_full = |text: &str| {
        custody_classify_file(text)
            .bare
            .iter()
            .map(|(line, col, token)| (*line, *col, token.clone()))
            .collect::<Vec<_>>()
    };
    let both =
        bare_full("let a = Command::new(\"s\").spawn(); let b = Command::new(\"t\").spawn();");
    assert_eq!(both.len(), 2);
    assert_eq!((both[0].0, both[1].0), (1, 1));
    assert_eq!(both[0].1, 9);
    assert!(both[1].1 > both[0].1);
    assert_eq!(both[0].2, "Command::new(s)");
    assert_eq!(both[1].2, "Command::new(t)");
    let one = bare_full("let c = std::process::Command::new(\"sleep\").spawn();");
    assert_eq!(
        one,
        [(1, 9, String::from("std::process::Command::new(sleep)"))]
    );
    let aliased = bare_full("let c = P11ReviewCommand::new(\"sleep\").spawn();");
    assert_eq!(
        aliased,
        [(1, 9, String::from("P11ReviewCommand::new(sleep)"))]
    );
}

#[test]
fn custody_transfer_audit_fails_closed() {
    let tx = |text: &str| custody_classify_transfers(text);
    // The allowlisted form passes: into_inner textually inside the
    // argument list of an allowlisted receiving constructor.
    for code in [
        "let g = SystemScopeChildGuard::new(child.into_inner());",
        "let g = OwnedMapper::from_child(owned.into_inner(), dur);",
        "let g = SystemScopeChildGuard::new(ParkedSleep::into_inner(g));",
    ] {
        let found = tx(code);
        assert_eq!(found.received.len(), 1, "received: {code}");
        assert!(found.bare.is_empty(), "nothing bare: {code}");
        assert!(found.unrowable.is_empty(), "nothing unrowable: {code}");
        assert!(found.defs.is_empty(), "no defs: {code}");
    }
    // Everything else into_inner is unrowable: statement splits,
    // control-flow blocks (if let / while let included — no
    // classifier to fool), paren groups, non-allowlisted calls,
    // pushes, struct literals, tuples. No rows can bless these.
    for code in [
        "let _accepted = child.into_inner();",
        "fn f() { let tmp = (guard.into_inner()); }",
        "fn f() { if let Some(x) = y { guard.into_inner(); } }",
        "fn f() { while let Some(x) = y { guard.into_inner(); } }",
        "fn f() { if c { guard.into_inner(); } }",
        "fn f() { for x in y { guard.into_inner(); } }",
        "fn f() { match x { _ => { guard.into_inner(); } } }",
        "let x = foo(guard.into_inner());",
        "let g = ParkedSleep::adopt_proven(guard.into_inner());",
        "let c = process::Child(guard.into_inner());",
        "let g = Children(vec![guard.into_inner()]);",
        "let g = mycrate::SystemScopeChildGuard::new(guard.into_inner());",
        "children.0.push(guard.into_inner());",
        "let child = Self { child: guard.into_inner() };",
        "let t = (result, events.into_inner());",
    ] {
        let found = tx(code);
        assert_eq!(found.unrowable.len(), 1, "unrowable: {code}");
        assert!(found.bare.is_empty(), "not rowable: {code}");
        assert!(found.received.is_empty(), "not received: {code}");
        assert!(found.defs.is_empty(), "no defs: {code}");
    }
    // The release definition itself is pinned separately (never a
    // row, never received): exactly one may exist.
    let found = tx("fn into_inner(mut self) -> Child {");
    assert_eq!(found.defs, [1]);
    assert!(found.bare.is_empty() && found.unrowable.is_empty());
    assert!(found.received.is_empty());
    // A method call on a variable that merely ends in `fn` is not
    // the definition.
    let found = tx("let x = my_fn.into_inner();");
    assert_eq!(found.unrowable.len(), 1);
    // forget/replace/swap/ManuallyDrop never auto-pass, in any
    // spelling — even enclosed in a guard call, even turbofished.
    for (code, token) in [
        ("std::mem::forget(child);", "forget:child"),
        ("mem::forget(self);", "forget:self"),
        (
            "mem::replace(&mut pinned, PinnedObjects::empty());",
            "replace:&mut pinned",
        ),
        (
            "mem::replace::<PinnedObjects>(&mut p, q());",
            "replace:&mut p",
        ),
        ("std::mem::swap(&mut a, &mut b);", "swap:&mut a"),
        ("replace(a, b);", "replace:a"),
        ("let x = Guard::new(mem::forget(y));", "forget:y"),
        ("std::mem::ManuallyDrop::new(first);", "manuallydrop:first"),
        ("ManuallyDrop::new(x);", "manuallydrop:x"),
    ] {
        let found = tx(code);
        assert_eq!(found.bare.len(), 1, "bare: {code}");
        assert_eq!(found.bare[0].2, token, "token: {code}");
        assert!(found.received.is_empty(), "never received: {code}");
        assert!(found.unrowable.is_empty(), "rowable: {code}");
        assert!(found.defs.is_empty(), "no defs: {code}");
    }
    // Value methods named replace/swap are not custody releases.
    for code in [
        "let s = text.replace(\"a\", \"b\");",
        "v.swap(0, 1);",
        "map.swap_remove(&k);",
    ] {
        let found = tx(code);
        assert!(found.bare.is_empty(), "ignored: {code}");
        assert!(found.received.is_empty(), "ignored: {code}");
        assert!(found.unrowable.is_empty(), "ignored: {code}");
        assert!(found.defs.is_empty(), "ignored: {code}");
    }
    // Longer identifiers, definitions, and quoted text never match.
    for code in [
        "let my_forget = 1; let reinto_inner = 2;",
        "fn forgettable() {} fn swap_views() {}",
        "let s = \"child.into_inner()\"; // mem::forget(x)",
    ] {
        let found = tx(code);
        assert!(found.bare.is_empty(), "ignored: {code}");
        assert!(found.received.is_empty(), "ignored: {code}");
        assert!(found.unrowable.is_empty(), "ignored: {code}");
        assert!(found.defs.is_empty(), "ignored: {code}");
    }
    // Allowlist exactness, directly.
    assert!(custody_caller_is_allowlisted("SystemScopeChildGuard::new"));
    assert!(custody_caller_is_allowlisted("OwnedMapper::from_child"));
    assert!(!custody_caller_is_allowlisted("Children"));
    assert!(!custody_caller_is_allowlisted("Child"));
    assert!(!custody_caller_is_allowlisted(
        "mycrate::SystemScopeChildGuard::new"
    ));
    assert!(!custody_caller_is_allowlisted(
        "ParkedSleep::spawn_unparked"
    ));
    assert!(!custody_caller_is_allowlisted("ParkedSleep::adopt_proven"));
    assert!(!custody_caller_is_allowlisted("push"));
    assert!(!custody_caller_is_allowlisted("process::Child"));
    assert!(!custody_caller_is_allowlisted("MyChildGuard::new"));
}

/// One `Xxx::new` argument: a plain string literal (decoded) or the
/// raw expression text.
enum CustodyNewArg {
    Literal(String),
    Expr(String),
}

/// One `Xxx::new(...)` call occurrence: byte offsets into the scanned
/// text. `name` is the full path as written (`Command`,
/// `std::process::Command`, or an alias like `P11ReviewCommand`).
struct CustodyNewOccurrence {
    at: usize,
    open: usize,
    name: String,
    arg: CustodyNewArg,
}

/// Every `Xxx::new(...)` call occurrence in `text`, outside strings
/// and comments. The `new` may carry a turbofish; whitespace is
/// tolerated around `::`. `newton`-style identifier continuations
/// never match.
fn custody_new_occurrences(text: &str) -> Vec<CustodyNewOccurrence> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut idx = 0;
    while idx < chars.len() {
        if let Some(end) = custody_trivia_end(&chars, idx) {
            idx = end;
            continue;
        }
        let Some((name, open)) = custody_parse_new_call(&chars, idx) else {
            idx += 1;
            continue;
        };
        let mut arg_start = custody_skip_gap(&chars, open + 1);
        let arg = if arg_start < chars.len() && chars[arg_start] == '"' {
            let (lit, end) = custody_parse_literal(&chars, arg_start);
            arg_start = end;
            CustodyNewArg::Literal(lit)
        } else {
            let start = arg_start;
            let mut depth = 0;
            while arg_start < chars.len() {
                if let Some(end) = custody_trivia_end(&chars, arg_start) {
                    arg_start = end;
                    continue;
                }
                match chars[arg_start] {
                    '(' | '[' | '{' => depth += 1,
                    ')' | ']' | '}' if depth == 0 => break,
                    ')' | ']' | '}' => depth -= 1,
                    ',' if depth == 0 => break,
                    _ => {}
                }
                arg_start += 1;
            }
            CustodyNewArg::Expr(
                chars[start..arg_start]
                    .iter()
                    .collect::<String>()
                    .trim()
                    .to_string(),
            )
        };
        out.push(CustodyNewOccurrence {
            at: idx,
            open,
            name,
            arg,
        });
        idx = open + 1;
    }
    out
}

/// Parse `[path::]new` + `(`/turbofish at `idx`. Returns the full
/// path and the offset of the argument `(`.
fn custody_parse_new_call(chars: &[char], idx: usize) -> Option<(String, usize)> {
    if idx > 0 && (chars[idx - 1].is_alphanumeric() || chars[idx - 1] == '_') {
        return None;
    }
    if idx >= chars.len() || !(chars[idx].is_alphabetic() || chars[idx] == '_') {
        return None;
    }
    let mut segments = Vec::new();
    let mut j = idx;
    loop {
        let start = j;
        while j < chars.len() && (chars[j].is_alphanumeric() || chars[j] == '_') {
            j += 1;
        }
        segments.push(chars[start..j].iter().collect::<String>());
        let mut k = j;
        while k < chars.len() && chars[k].is_whitespace() {
            k += 1;
        }
        if k + 1 < chars.len() && chars[k] == ':' && chars[k + 1] == ':' {
            // `new::<...>` is a turbofish call, not a longer path.
            if segments.last().map(String::as_str) == Some("new") {
                let mut t = k + 2;
                while t < chars.len() && chars[t].is_whitespace() {
                    t += 1;
                }
                if t < chars.len() && chars[t] == '<' {
                    break;
                }
            }
            j = k + 2;
            while j < chars.len() && chars[j].is_whitespace() {
                j += 1;
            }
            // A type turbofish (`Vec::<T>::new()`) is skipped whole.
            if j < chars.len() && chars[j] == '<' {
                let mut depth = 0;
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
                                j += 1;
                                break;
                            }
                        }
                        _ => {}
                    }
                    j += 1;
                }
                while j < chars.len() && chars[j].is_whitespace() {
                    j += 1;
                }
                if j + 1 >= chars.len() || chars[j] != ':' || chars[j + 1] != ':' {
                    break;
                }
                j += 2;
                while j < chars.len() && chars[j].is_whitespace() {
                    j += 1;
                }
            }
            continue;
        }
        break;
    }
    if segments.last().map(String::as_str) != Some("new") {
        return None;
    }
    while j < chars.len() && chars[j].is_whitespace() {
        j += 1;
    }
    if j < chars.len() && chars[j] == '(' {
        return Some((segments.join("::"), j));
    }
    if j + 1 < chars.len() && chars[j] == ':' && chars[j + 1] == ':' {
        let mut k = j + 2;
        while k < chars.len() && chars[k].is_whitespace() {
            k += 1;
        }
        if k < chars.len() && chars[k] == '<' {
            let mut depth = 0;
            while k < chars.len() {
                if let Some(end) = custody_trivia_end(chars, k) {
                    k = end;
                    continue;
                }
                match chars[k] {
                    '<' => depth += 1,
                    '>' => {
                        depth -= 1;
                        if depth == 0 {
                            k += 1;
                            break;
                        }
                    }
                    _ => {}
                }
                k += 1;
            }
            while k < chars.len() && chars[k].is_whitespace() {
                k += 1;
            }
            if k < chars.len() && chars[k] == '(' {
                return Some((segments.join("::"), k));
            }
        }
    }
    None
}

/// True for exactly the process-`Command` paths (bare, `process::`,
/// `std::process::`). Anything else ending in `::new` — aliases,
/// `mycrate::Command`, `Vec::new`, test doubles — is not a recognized
/// constructor: without import resolution there is no sound way to
/// bless it, so spawn-bearing shapes fail closed as splits.
fn custody_is_command_new(name: &str) -> bool {
    matches!(
        name,
        "Command::new" | "process::Command::new" | "std::process::Command::new"
    )
}

/// Offset just past the argument list whose `(` is at `open`, or
/// `None` when unbalanced.
fn custody_call_end(chars: &[char], open: usize) -> Option<usize> {
    let mut depth = 0;
    let mut idx = open;
    while idx < chars.len() {
        if let Some(end) = custody_trivia_end(chars, idx) {
            idx = end;
            continue;
        }
        match chars[idx] {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(idx + 1);
                }
            }
            _ => {}
        }
        idx += 1;
    }
    None
}

/// Skip whitespace and comments from `idx`. Strings are NOT
/// skipped: the gap before a program literal ends AT its quote.
fn custody_skip_gap(chars: &[char], idx: usize) -> usize {
    let mut i = idx;
    while i < chars.len() {
        if chars[i].is_whitespace() {
            i += 1;
            continue;
        }
        if chars[i] == '/'
            && i + 1 < chars.len()
            && (chars[i + 1] == '/' || chars[i + 1] == '*')
            && let Some(end) = custody_trivia_end(chars, i)
        {
            i = end;
            continue;
        }
        break;
    }
    i
}

/// (open, close) offsets of every balanced paren pair, lexer-aware,
/// sorted by open offset. Unmatched closers are ignored.
fn custody_paren_pairs(text: &str) -> Vec<(usize, usize)> {
    let chars: Vec<char> = text.chars().collect();
    let mut stack = Vec::new();
    let mut pairs = Vec::new();
    let mut idx = 0;
    while idx < chars.len() {
        if let Some(end) = custody_trivia_end(&chars, idx) {
            idx = end;
            continue;
        }
        match chars[idx] {
            '(' => stack.push(idx),
            ')' => {
                if let Some(open) = stack.pop() {
                    pairs.push((open, idx));
                }
            }
            _ => {}
        }
        idx += 1;
    }
    pairs.sort_by_key(|&(open, _)| open);
    pairs
}

/// The identifier path immediately before the `(` at `open`
/// (`ParkedSleep::spawn_unparked`, `map`, `Children`), or `None` when
/// there is none (a turbofish caller never matches: fail closed).
fn custody_caller_before(chars: &[char], open: usize) -> Option<String> {
    let mut end = open;
    while end > 0 && chars[end - 1].is_whitespace() {
        end -= 1;
    }
    let mut start = end;
    while start > 0
        && (chars[start - 1].is_alphanumeric()
            || chars[start - 1] == '_'
            || chars[start - 1] == ':')
    {
        start -= 1;
    }
    if start == end {
        return None;
    }
    Some(chars[start..end].iter().collect())
}

/// Guard types whose constructor call takes custody of the child it
/// encloses. Match is per `::` segment: `MyChildGuard` never matches.
const CUSTODY_GUARD_TYPES: [&str; 14] = [
    "ParkedSleep",
    "ShWrappedSleep",
    "ChildReaper",
    "ChildrenGuard",
    "ChildGuard",
    "ExitMappingChildGuard",
    "ExitMappingChildrenGuard",
    "SystemScopeChildGuard",
    "OwnedMapper",
    "Child",
    "Children",
    "OwnedChild",
    "OwnedStoppedChild",
    "StoppedShell",
];

/// True when a caller path names a custody guard. Bare `Child` and
/// `Children` name the local guard tuples; a qualified
/// `process::Child` is the std type and blesses nothing.
fn custody_caller_is_guard(caller: &str) -> bool {
    let has_path = caller.contains("::");
    caller.rsplit("::").any(|segment| {
        CUSTODY_GUARD_TYPES.contains(&segment)
            && (segment != "Child" && segment != "Children" || !has_path)
    })
}

/// What the method chain starting at `from` (just past a `new` call's
/// closing paren) does: the dot offsets of its direct zero-arg
/// `.spawn()` calls, and whether it waits inline (`.output()`,
/// `.status()`, or `.wait()`/`.wait_with_output()` on the spawned
/// child — all reap before the chain ends). Nested groups contribute
/// nothing (their spawns belong to their own occurrences); turbofish
/// spawns never match; `?` continues the chain.
struct CustodyChainTerms {
    spawn_dots: Vec<usize>,
    waited: bool,
}

fn custody_chain_terms(chars: &[char], from: usize) -> CustodyChainTerms {
    let mut terms = CustodyChainTerms {
        spawn_dots: Vec::new(),
        waited: false,
    };
    let mut idx = from;
    let mut depth = 0;
    while idx < chars.len() {
        if let Some(end) = custody_trivia_end(chars, idx) {
            idx = end;
            continue;
        }
        match chars[idx] {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' if depth == 0 => break,
            ')' | ']' | '}' => depth -= 1,
            ';' | ',' if depth == 0 => break,
            '.' if depth == 0 => {
                if idx > 0 && chars[idx - 1] == '.' {
                    idx += 1;
                    continue;
                }
                let mut j = custody_skip_gap(chars, idx + 1);
                let name_start = j;
                while j < chars.len() && (chars[j].is_alphanumeric() || chars[j] == '_') {
                    j += 1;
                }
                let name: String = chars[name_start..j].iter().collect();
                let k = custody_skip_gap(chars, j);
                let turbo = k + 1 < chars.len() && chars[k] == ':' && chars[k + 1] == ':';
                if !turbo && k < chars.len() && chars[k] == '(' {
                    if name == "spawn" {
                        if custody_skip_gap(chars, k + 1) < chars.len()
                            && chars[custody_skip_gap(chars, k + 1)] == ')'
                        {
                            terms.spawn_dots.push(idx);
                        }
                    } else if name == "output"
                        || name == "status"
                        || name == "wait"
                        || name == "wait_with_output"
                    {
                        terms.waited = true;
                    }
                }
            }
            _ => {}
        }
        idx += 1;
    }
    terms
}

/// Byte offsets of every zero-arg `.spawn` dot outside strings and
/// comments. Fixture `spawn(a, b)`, `scope.spawn(||)`, turbofish
/// spawns, `..`-ranges, and `spawns`-style identifier continuations
/// never match.
fn custody_spawn_dots(text: &str) -> Vec<usize> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut idx = 0;
    while idx < chars.len() {
        if let Some(end) = custody_trivia_end(&chars, idx) {
            idx = end;
            continue;
        }
        if chars[idx] == '.'
            && (idx == 0 || chars[idx - 1] != '.')
            && idx + 6 <= chars.len()
            && chars[idx + 1..idx + 6] == ['s', 'p', 'a', 'w', 'n']
            && (idx + 6 >= chars.len()
                || !(chars[idx + 6].is_alphanumeric() || chars[idx + 6] == '_'))
        {
            let k = custody_skip_gap(&chars, idx + 6);
            let turbo = k + 1 < chars.len() && chars[k] == ':' && chars[k + 1] == ':';
            if !turbo
                && k < chars.len()
                && chars[k] == '('
                && custody_skip_gap(&chars, k + 1) < chars.len()
                && chars[custody_skip_gap(&chars, k + 1)] == ')'
            {
                out.push(idx);
            }
        }
        idx += 1;
    }
    out
}

/// Display token for an occurrence: constructor path plus program
/// head — literal value or raw expression text (truncated). The
/// constructor prefix is load-bearing: an alias at an exempted
/// column still mismatches. Used in messages and as the occurrence
/// half of an exemption-row key.
fn custody_occurrence_token(occ: &CustodyNewOccurrence) -> String {
    let head = match &occ.arg {
        CustodyNewArg::Literal(lit) => lit.clone(),
        CustodyNewArg::Expr(expr) => expr.clone(),
    };
    let head = if head.chars().count() > 60 {
        format!("{}...", head.chars().take(60).collect::<String>())
    } else {
        head
    };
    format!("{}({head})", occ.name)
}

/// 1-based (line, column) of a char offset from char-based line
/// starts. Shared by the spawn and transfer classifiers so a row
/// key means the same in both.
fn custody_line_col(line_starts: &[usize], off: usize) -> (usize, usize) {
    let line = line_starts.partition_point(|&start| start <= off);
    (line, off - line_starts[line - 1] + 1)
}

/// A bare spawn occurrence keyed by occurrence: 1-based line,
/// 1-based column of the constructor start, and token.
fn custody_bare_occurrence(
    line_starts: &[usize],
    occ: &CustodyNewOccurrence,
) -> (usize, usize, String) {
    let (line, col) = custody_line_col(line_starts, occ.at);
    (line, col, custody_occurrence_token(occ))
}

/// Per-occurrence classification of one file: bare spawns as
/// (1-based line, 1-based column, token), split halves as (line,
/// token), guarded `Command` lines, and the Other/waited counts.
struct CustodyFileClasses {
    bare: Vec<(usize, usize, String)>,
    splits: Vec<(usize, String)>,
    guarded: Vec<usize>,
    other: usize,
    waited: usize,
}
