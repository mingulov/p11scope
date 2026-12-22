
/// Every finite ABANDON reason is either emitted by a named producer
/// site or explicitly reserved in the shared contract. A reason with
/// neither would let the fixture's wire coverage (removal reasons
/// 0..=9) silently outrun the live producer. Emission means an
/// executable reason-bearing removal/settlement site, never bare
/// token presence: the import block already names every token, so a
/// scope-loss mutant that keeps its import must be rejected.
#[test]
fn object_journal_every_reason_has_an_emitter_or_a_reservation() {
    use p11scope_ebpf_common::object_journal::{
        JOURNAL_REASON_ABI_REFUSED, JOURNAL_REASON_ENTRY_COLLISION, JOURNAL_REASON_EXEC_EXIT,
        JOURNAL_REASON_IDENTITY_REFUSED, JOURNAL_REASON_INSERT_FAILED,
        JOURNAL_REASON_PARTIAL_TRANSACTION, JOURNAL_REASON_SCOPE_LOST, JOURNAL_REASON_STOP_CLEANUP,
        JOURNAL_REASON_SYNC_RETURN_RESULT_LOST,
    };
    assert_eq!(
        [
            JOURNAL_REASON_ENTRY_COLLISION,
            JOURNAL_REASON_INSERT_FAILED,
            JOURNAL_REASON_SCOPE_LOST,
            JOURNAL_REASON_ABI_REFUSED,
            JOURNAL_REASON_IDENTITY_REFUSED,
            JOURNAL_REASON_EXEC_EXIT,
            JOURNAL_REASON_STOP_CLEANUP,
            JOURNAL_REASON_PARTIAL_TRANSACTION,
            JOURNAL_REASON_SYNC_RETURN_RESULT_LOST,
        ],
        [1, 2, 3, 4, 5, 6, 7, 8, 9],
        "the finite reason set is exactly 1..=9"
    );
    let read = |path: &str| std::fs::read_to_string(path).unwrap_or_else(|_| panic!("read {path}"));
    let main_rs = split_sources::read("crates/ebpf/src/main.rs");
    let roots_rs = read("crates/ebpf/src/journal_roots.rs");
    let owner_c = read("crates/ebpf/native/task_owner.c");
    let owner_h = read("crates/ebpf/native/task_owner.h");
    let journal_c = read("crates/ebpf/native/object_journal.c");
    let fixture_c = read("tests/fixtures/object-journal/journal_owner_tests.c");
    let common = split_sources::read("crates/ebpf-common/src/object_journal.rs");
    for (define, expected) in [
        (
            "#define P11_OWNER_START_REASON_COLLISION",
            JOURNAL_REASON_ENTRY_COLLISION,
        ),
        (
            "#define P11_OWNER_START_REASON_EXEC_EXIT",
            JOURNAL_REASON_EXEC_EXIT,
        ),
    ] {
        let line = owner_h
            .lines()
            .find(|line| line.starts_with(define))
            .unwrap_or_else(|| panic!("native define {define}"));
        let literal = line[define.len()..].trim().trim_end_matches('U').trim();
        let native: u32 = literal.parse().expect("native reason parses");
        assert_eq!(native, expected, "native and wire reason numbers agree");
    }
    /// Executable reason-bearing call sites: comment-stripped
    /// source lines that carry both the reason token and a
    /// removal/settlement call shape. Import lines, prose, and
    /// commented-out calls never match: they carry no live call.
    fn executable_sites(text: &str, token: &str, calls: &[&str]) -> Vec<String> {
        strip_comments(text)
            .lines()
            .filter(|line| line.contains(token) && calls.iter().any(|call| line.contains(call)))
            .map(str::to_string)
            .collect()
    }
    /// Strip C/Rust line (`//`) and block (`/* */`) comments,
    /// honoring quoted strings and char literals. Commented-out
    /// emitters and calls never classify as executable. Newlines
    /// survive, so reported line numbers stay stable.
    fn strip_comments(text: &str) -> String {
        enum State {
            Code,
            Line,
            Block,
            Str,
        }
        let mut out = String::with_capacity(text.len());
        let mut state = State::Code;
        let mut escape = false;
        let chars: Vec<char> = text.chars().collect();
        let mut index = 0;
        // A quote opens a char literal only with its closer in
        // reach (`'x'`, `'\n'`): Rust lifetimes (`&'a`) stay code.
        let char_len = |chars: &[char]| {
            if chars.len() > 2 && chars[1] != '\\' && chars[2] == '\'' {
                Some(3)
            } else if chars.len() > 3 && chars[1] == '\\' && chars[3] == '\'' {
                Some(4)
            } else {
                None
            }
        };
        while index < chars.len() {
            let c = chars[index];
            match state {
                State::Code => {
                    if c == '/' && chars.get(index + 1) == Some(&'/') {
                        index += 2;
                        state = State::Line;
                        continue;
                    }
                    if c == '/' && chars.get(index + 1) == Some(&'*') {
                        index += 2;
                        state = State::Block;
                        continue;
                    }
                    if c == '"' {
                        out.push(c);
                        index += 1;
                        state = State::Str;
                        continue;
                    }
                    if c == '\''
                        && let Some(len) = char_len(&chars[index..])
                    {
                        out.push_str(&chars[index..index + len].iter().collect::<String>());
                        index += len;
                        continue;
                    }
                    out.push(c);
                    index += 1;
                }
                State::Line => {
                    if c == '\n' {
                        out.push(c);
                        state = State::Code;
                    }
                    index += 1;
                }
                State::Block => {
                    if c == '*' && chars.get(index + 1) == Some(&'/') {
                        index += 2;
                        state = State::Code;
                    } else {
                        if c == '\n' {
                            out.push(c);
                        }
                        index += 1;
                    }
                }
                State::Str => {
                    out.push(c);
                    if escape {
                        escape = false;
                    } else if c == '\\' {
                        escape = true;
                    } else if c == '"' {
                        state = State::Code;
                    }
                    index += 1;
                }
            }
        }
        out
    }
    /// A bare reserved numeric (7/8): decimal or hex, balanced
    /// outer grouping parens, one outer cast, and integer suffixes
    /// tolerated, nothing else. Grouping (`(7U)`) wraps the whole
    /// argument; a cast (`(u32)7`) leaves trailing content.
    fn is_reserved_numeric(argument: &str) -> bool {
        let mut argument = argument.trim();
        loop {
            let trimmed = argument.trim();
            // Balanced outer grouping: the leading `(` matches the
            // final `)`, so stripping peels one grouping layer.
            if trimmed.len() >= 2 && trimmed.starts_with('(') && trimmed.ends_with(')') {
                let bytes = trimmed.as_bytes();
                let mut depth = 0u32;
                let mut wraps = true;
                for (index, &byte) in bytes.iter().enumerate() {
                    if byte == b'(' {
                        depth += 1;
                    } else if byte == b')' {
                        depth -= 1;
                        if depth == 0 && index + 1 < bytes.len() {
                            wraps = false;
                            break;
                        }
                    }
                }
                if wraps && depth == 0 {
                    argument = trimmed[1..trimmed.len() - 1].trim();
                    continue;
                }
            }
            // One outer cast prefix (`(u32)7`) tolerated: a leading
            // group with trailing content is a cast, not grouping.
            // Strip through the `)` matching the leading `(`: the
            // cast type itself may contain parentheses
            // (`(__typeof__(reason))0x7UL`).
            if trimmed.starts_with('(') {
                let bytes = trimmed.as_bytes();
                let mut depth = 0u32;
                let mut close = None;
                for (index, &byte) in bytes.iter().enumerate() {
                    if byte == b'(' {
                        depth += 1;
                    } else if byte == b')' {
                        depth -= 1;
                        if depth == 0 {
                            close = Some(index);
                            break;
                        }
                    }
                }
                if let Some(close) = close {
                    let rest = trimmed[close + 1..].trim();
                    if !rest.is_empty() {
                        argument = rest;
                        continue;
                    }
                }
            }
            argument = trimmed;
            break;
        }
        let digits = argument.trim_end_matches(['U', 'u', 'L', 'l']);
        let value = if let Some(hex) = digits
            .strip_prefix("0x")
            .or_else(|| digits.strip_prefix("0X"))
        {
            u32::from_str_radix(hex, 16).ok()
        } else {
            digits.parse::<u32>().ok()
        };
        matches!(value, Some(7 | 8))
    }
    /// Reserved numerics (7/8) in native reason positions: every
    /// offending assignment spelling and every whole (possibly
    /// wrapped) reason-taking call whose reason argument is a bare
    /// 7/8, for production (must be none) and mutants (must be
    /// some). Comment-stripped throughout.
    fn reserved_numeric_sites(text: &str) -> Vec<String> {
        let code = strip_comments(text);
        let mut sites = Vec::new();
        for (index, line) in code.lines().enumerate() {
            for spelling in ["= 7", "=7", "= 8", "=8"] {
                if line.contains("reason") && line.contains(spelling) {
                    sites.push(format!("{}: {line}", index + 1));
                }
            }
        }
        // Explicit inventory of reason-taking native calls and
        // their reason-argument positions: removal calls carry the
        // reason last, while the forwarding settlement call carries
        // it second (`key, reason, &journal`).
        for (shape, position) in [
            ("remove_start(", None),
            ("start_remove_reason(", None),
            ("p11_journal_settle_prepare(", Some(1)),
        ] {
            let mut rest = code.as_str();
            while let Some(at) = rest.find(shape) {
                let lineno = code.len() - rest.len() + at;
                let lineno = code[..lineno].matches('\n').count() + 1;
                rest = &rest[at + shape.len()..];
                // Balance to the call's own closing paren, across
                // wrapped lines.
                let mut depth = 1u32;
                let mut end = None;
                for (offset, c) in rest.char_indices() {
                    match c {
                        '(' => depth += 1,
                        ')' => {
                            depth -= 1;
                            if depth == 0 {
                                end = Some(offset);
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                let Some(end) = end else {
                    sites.push(format!("{lineno}: unbalanced {shape} call"));
                    break;
                };
                let args = &rest[..end];
                let mut parts = Vec::new();
                let mut depth = 0u32;
                let mut start = 0;
                for (offset, c) in args.char_indices() {
                    match c {
                        '(' => depth += 1,
                        ')' => depth = depth.saturating_sub(1),
                        ',' if depth == 0 => {
                            parts.push(&args[start..offset]);
                            start = offset + 1;
                        }
                        _ => {}
                    }
                }
                parts.push(&args[start..]);
                let reason = match position {
                    None => parts.last().copied().unwrap_or(args),
                    Some(index) => {
                        let Some(reason) = parts.get(index).copied() else {
                            rest = &rest[end + 1..];
                            continue;
                        };
                        reason
                    }
                };
                if is_reserved_numeric(reason) {
                    let call: String = args.chars().filter(|c| !c.is_whitespace()).collect();
                    sites.push(format!("{lineno}: {shape}{call})"));
                }
                rest = &rest[end + 1..];
            }
        }
        sites
    }
    // The main import block names every Rust-side token, so whole-file
    // presence cannot tell an emitter from an import. Pin that trap:
    // the import must still carry all five tokens, and only the
    // call-shaped lines below count as emitters.
    let import_marker = "use p11scope_ebpf_common::object_journal::{";
    let import_at = main_rs.find(import_marker).expect("reason import block");
    let import_end = main_rs[import_at..].find("};").expect("import end") + import_at + "};".len();
    let import_block = &main_rs[import_at..import_end];
    for token in [
        "JOURNAL_REASON_INSERT_FAILED",
        "JOURNAL_REASON_SCOPE_LOST",
        "JOURNAL_REASON_ABI_REFUSED",
        "JOURNAL_REASON_IDENTITY_REFUSED",
        "JOURNAL_REASON_SYNC_RETURN_RESULT_LOST",
    ] {
        assert!(import_block.contains(token), "import still names {token}");
    }
    // Native calls may wrap the reason onto the next line; join wrapped
    // call lines so the shape check sees whole calls.
    let owner_joined = owner_c.replace(",\n", ", ");
    // Each named emitter, individually: at least one executable
    // reason-bearing removal/settlement site in its producer file.
    assert!(
        !executable_sites(
            &owner_joined,
            "P11_OWNER_START_REASON_COLLISION",
            &["remove_start("]
        )
        .is_empty(),
        "entry-collision emitter: reason-bearing remove_start in task_owner.c"
    );
    assert!(
        !executable_sites(
            main_rs,
            "JOURNAL_REASON_INSERT_FAILED",
            &["start_remove_for::<JOURNAL>("]
        )
        .is_empty(),
        "insert-failed emitter: reason-bearing removal in main.rs"
    );
    assert!(
        !executable_sites(
            main_rs,
            "JOURNAL_REASON_SCOPE_LOST",
            &["start_remove_rc_for::<JOURNAL>("]
        )
        .is_empty(),
        "scope-lost emitter: reason-bearing removal in main.rs"
    );
    assert!(
        !executable_sites(
            main_rs,
            "JOURNAL_REASON_ABI_REFUSED",
            &[
                "start_remove_for::<JOURNAL>(",
                "start_discard_for::<JOURNAL>("
            ]
        )
        .is_empty(),
        "abi-refused emitter: reason-bearing removal in main.rs"
    );
    assert!(
        !executable_sites(
            main_rs,
            "JOURNAL_REASON_IDENTITY_REFUSED",
            &["start_remove_for::<JOURNAL>("]
        )
        .is_empty(),
        "identity-refused emitter: reason-bearing removal in main.rs"
    );
    assert!(
        !executable_sites(
            &roots_rs,
            "JOURNAL_REASON_IDENTITY_REFUSED",
            &["remove(&key"]
        )
        .is_empty(),
        "identity-refused emitter: reason-bearing remove in journal_roots.rs"
    );
    assert!(
        !executable_sites(
            &owner_joined,
            "P11_OWNER_START_REASON_EXEC_EXIT",
            &["remove_start("]
        )
        .is_empty(),
        "exec-exit emitter: reason-bearing remove_start in task_owner.c"
    );
    assert!(
        !executable_sites(
            main_rs,
            "JOURNAL_REASON_SYNC_RETURN_RESULT_LOST",
            &["start_remove_for::<JOURNAL>("]
        )
        .is_empty(),
        "sync-return-result-lost emitter: reason-bearing removal in main.rs"
    );
    assert!(
        !executable_sites(
            &roots_rs,
            "JOURNAL_REASON_SYNC_RETURN_RESULT_LOST",
            &["remove(&key"]
        )
        .is_empty(),
        "sync-return-result-lost emitter: reason-bearing remove in journal_roots.rs"
    );
    let completion = roots_rs
        .split("fn completion_reason")
        .nth(1)
        .and_then(|tail| tail.split("\n}\n").next())
        .expect("completion_reason body");
    assert!(
        completion.contains("JOURNAL_REASON_SYNC_RETURN_RESULT_LOST"),
        "unsettled completion names sync-return-result-lost"
    );
    let settle = journal_c
        .split("u32 p11_journal_settle_prepare")
        .nth(1)
        .and_then(|tail| tail.split("u32 p11_journal_settle_finish").next())
        .expect("settle prepare body");
    assert!(
        settle.contains("reason = 9;"),
        "unsettled normal removal coerces to sync-return-result-lost"
    );
    assert_eq!(
        journal_c.matches("reason = 9;").count(),
        1,
        "the settle coercion is the only numeric reason emission"
    );
    // Negative control: the review's counterexample — every scope-loss
    // use outside the import re-pointed at another finite reason.
    // Whole-file presence stays green on this mutant; the
    // executable-site check must reject it.
    let scope_site = "start_remove_rc_for::<JOURNAL>(&key, false, JOURNAL_REASON_SCOPE_LOST)";
    assert!(
        main_rs[import_end..].contains(scope_site),
        "mutant removes a real scope-loss site"
    );
    let mutant = format!(
        "{import_block}{}",
        main_rs[import_end..].replace("JOURNAL_REASON_SCOPE_LOST", "JOURNAL_REASON_INSERT_FAILED")
    );
    assert!(
        mutant.contains("JOURNAL_REASON_SCOPE_LOST"),
        "mutant keeps the import: whole-file presence stays green"
    );
    assert!(
        executable_sites(
            &mutant,
            "JOURNAL_REASON_SCOPE_LOST",
            &["start_remove_rc_for::<JOURNAL>("]
        )
        .is_empty(),
        "scope-loss mutant rejected"
    );
    // Negative controls: the scope-loss emitter lost, its former call
    // surviving only in a comment — line, block, and multi-line block
    // spellings. Line matching counts each comment as an emitter;
    // comment-stripped classification must reject all three.
    assert_eq!(
        main_rs[import_end..].matches(scope_site).count(),
        1,
        "scope-loss call anchor"
    );
    for (label, commented_site) in [
        (
            "line",
            "//start_remove_rc_for::<JOURNAL>(&key, false, JOURNAL_REASON_SCOPE_LOST)",
        ),
        (
            "block",
            "/*start_remove_rc_for::<JOURNAL>(&key, false, JOURNAL_REASON_SCOPE_LOST)*/",
        ),
        (
            "multi-line block",
            "/* open\n        match start_remove_rc_for::<JOURNAL>(&key, false, JOURNAL_REASON_SCOPE_LOST);\n        close */",
        ),
    ] {
        let commented = format!(
            "{import_block}{}",
            main_rs[import_end..].replacen(scope_site, commented_site, 1)
        );
        assert!(
            commented.contains("JOURNAL_REASON_SCOPE_LOST"),
            "{label} comment preserves the token"
        );
        assert!(
            executable_sites(
                &commented,
                "JOURNAL_REASON_SCOPE_LOST",
                &["start_remove_rc_for::<JOURNAL>("]
            )
            .is_empty(),
            "{label} commented-out emitter rejected"
        );
    }
    for reserved in [
        "JOURNAL_REASON_STOP_CLEANUP",
        "JOURNAL_REASON_PARTIAL_TRANSACTION",
    ] {
        assert!(
            !main_rs.contains(reserved)
                && !roots_rs.contains(reserved)
                && !owner_c.contains(reserved)
                && !journal_c.contains(reserved),
            "{reserved} stays unemitted while it is reserved"
        );
        let documented = common
            .lines()
            .any(|line| line.contains(reserved) && line.to_lowercase().contains("reserved"));
        assert!(
            documented,
            "{reserved} carries its reservation in the shared contract"
        );
    }
    // Numeric C positions: production C emits no reserved numeric
    // reason, neither as an assignment spelling nor as a reason
    // argument to a whole (possibly wrapped) native call. The settle
    // coercion above is the only numeric reason assignment, and it
    // names 9.
    for (name, text) in [("task_owner.c", &owner_c), ("object_journal.c", &journal_c)] {
        assert!(
            reserved_numeric_sites(text).is_empty(),
            "{name}: numeric reserved reason in production C: {:?}",
            reserved_numeric_sites(text)
        );
    }
    // Negative controls: a reserved numeric smuggled into one real
    // reason argument — `7U` at a single-line slot-bound call, `8U`
    // at the wrapped exec-exit call — with the other named emitters
    // intact. The assignment-spelling scan passes both mutants; the
    // reason-argument check must reject them.
    let slot_bound = "remove_start(ctl, owner, key, P11_OWNER_START_REASON_COLLISION);";
    assert_eq!(
        owner_c.matches(slot_bound).count(),
        4,
        "slot-bound call sites"
    );
    // The exec-exit reason has one emitter, the wrapped call in the
    // cleanup sweep callback; its mutant necessarily drops that token,
    // so only the other named emitter must survive there.
    assert_eq!(
        owner_c.matches("P11_OWNER_START_REASON_EXEC_EXIT").count(),
        1,
        "exec-exit emitter anchor"
    );
    for (label, mutant, kept) in [
        (
            "7U",
            owner_c.replacen(slot_bound, "remove_start(ctl, owner, key, 7U);", 1),
            &[
                "P11_OWNER_START_REASON_COLLISION",
                "P11_OWNER_START_REASON_EXEC_EXIT",
            ][..],
        ),
        (
            "8U-wrapped",
            owner_c.replacen("P11_OWNER_START_REASON_EXEC_EXIT", "8U", 1),
            &["P11_OWNER_START_REASON_COLLISION"][..],
        ),
    ] {
        assert_ne!(mutant, owner_c, "{label} mutant changes the source");
        assert!(
            kept.iter().all(|token| mutant.contains(token)),
            "{label} keeps named emitters: token presence stays green"
        );
        assert!(
            !reserved_numeric_sites(&mutant).is_empty(),
            "{label} numeric reason argument rejected"
        );
    }
    // Round-4 counterexamples: the forwarding settlement call's
    // second argument and parenthesized numerics at a real
    // removal call. Both keep the named emitters intact.
    let settle_call = "p11_journal_settle_prepare(key, reason, &journal)";
    assert_eq!(
        owner_c.matches(settle_call).count(),
        1,
        "settlement forwarding call anchor"
    );
    let return_site = "return start_remove_reason(key, required, P11_OWNER_START_REASON_RETURN);";
    assert_eq!(
        owner_c.matches(return_site).count(),
        1,
        "return removal call anchor"
    );
    for (label, mutant) in [
        (
            "settle-7U",
            owner_c.replacen(
                settle_call,
                "p11_journal_settle_prepare(key, 7U, &journal)",
                1,
            ),
        ),
        (
            "grouped-7U",
            owner_c.replacen("P11_OWNER_START_REASON_RETURN", "(7U)", 1),
        ),
        (
            "grouped-8U",
            owner_c.replacen("P11_OWNER_START_REASON_RETURN", "(8U)", 1),
        ),
    ] {
        assert!(
            mutant.contains("P11_OWNER_START_REASON_COLLISION")
                && mutant.contains("P11_OWNER_START_REASON_EXEC_EXIT"),
            "{label} keeps named emitters: token presence stays green"
        );
        assert!(
            !reserved_numeric_sites(&mutant).is_empty(),
            "{label} numeric reason argument rejected"
        );
    }
    // Round-5 counterexample: a cast whose type contains
    // parentheses, at the unanchored forwarding call. Stripping
    // only through the first `)` leaves `)0x7UL`, which no parser
    // recognizes. Sibling cast-with-parens spellings and the
    // retained ordinary cast/grouping forms ride the same anchor.
    // All keep the named emitters intact.
    let forward_call = "long rc = remove_start(ctl, owner, key, reason);";
    assert_eq!(
        owner_c.matches(forward_call).count(),
        1,
        "forwarding call anchor"
    );
    for (label, mutant) in [
        (
            "typeof-cast-7",
            owner_c.replacen(
                forward_call,
                "long rc = remove_start(ctl, owner, key, (__typeof__(reason))0x7UL);",
                1,
            ),
        ),
        (
            "typeof-cast-8",
            owner_c.replacen(
                forward_call,
                "long rc = remove_start(ctl, owner, key, (__typeof__(x))8);",
                1,
            ),
        ),
        (
            "grouped-typeof-cast-8",
            owner_c.replacen(
                forward_call,
                "long rc = remove_start(ctl, owner, key, ((__typeof__(reason))8U));",
                1,
            ),
        ),
        (
            "cast-grouped-hex-8",
            owner_c.replacen(
                forward_call,
                "long rc = remove_start(ctl, owner, key, (u32)(0X8ULL));",
                1,
            ),
        ),
        (
            "double-cast-7",
            owner_c.replacen(
                forward_call,
                "long rc = remove_start(ctl, owner, key, ((u32))7);",
                1,
            ),
        ),
        (
            "cast-7",
            owner_c.replacen(
                forward_call,
                "long rc = remove_start(ctl, owner, key, (u32)7);",
                1,
            ),
        ),
        (
            "nested-grouped-7",
            owner_c.replacen(
                forward_call,
                "long rc = remove_start(ctl, owner, key, ((7U)));",
                1,
            ),
        ),
    ] {
        assert!(
            mutant.contains("P11_OWNER_START_REASON_COLLISION")
                && mutant.contains("P11_OWNER_START_REASON_EXEC_EXIT"),
            "{label} keeps named emitters: token presence stays green"
        );
        assert!(
            !reserved_numeric_sites(&mutant).is_empty(),
            "{label} numeric reason argument rejected"
        );
    }
    // Native reason numbers stay out of the reserved codes.
    for line in owner_h.lines() {
        if let Some(rest) = line.strip_prefix("#define P11_OWNER_START_REASON_") {
            let literal = rest
                .split_whitespace()
                .nth(1)
                .expect("native reason value")
                .trim_end_matches('U');
            let native: u32 = literal.parse().expect("native reason parses");
            assert!(
                !matches!(native, 7 | 8),
                "native reason avoids reserved codes: {line}"
            );
        }
    }
    // Reserved numerics stay distinct from fixture injection: the
    // producer matrix injects every wire reason 0..=9 through the
    // public removal entry (wire coverage, not emission evidence),
    // while production C above emits no numeric 7/8.
    assert!(
        fixture_c.contains("for (u32 reason = 0; reason <= 9; reason++)"),
        "fixture injects the full wire reason range"
    );
}
