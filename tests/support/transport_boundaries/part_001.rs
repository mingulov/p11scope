// One declaration per test binary (at the crate root): including the
// helper here as well trips clippy::duplicate_mod.
use super::split_sources;

const JOURNAL: &str = "src/semantics_objects/journal.rs";
const JOURNAL_TESTS: &str = "src/semantics_objects/journal/tests.rs";
/// Sole authorized home of the corroboration shape: the file that
/// really holds `end_agrees_with_begin` after the split.
const CORROBORATION_HOME: &str = "src/semantics_objects/journal/ingest/wire_decode.rs";
/// The facade's unique test-only declaration of the fixture child.
/// Byte-exact: any gate change, redirect or duplicate revokes the
/// fixture exemption.
const TESTS_CHILD_DECLARATION: &str = "#[cfg(test)]\npub(crate) mod tests;";
const INPUT: &str = "src/discovery/caller_registry/instance_input.rs";
const CORROBORATION: &str = "    if base.continuity.entry_ip != begin.entry_ip() {\n        return false;\n    }\n    if !stamp_agrees(&base.continuity.entry_stamp, &begin.entry_stamp()) {\n        return false;\n    }";
const MODEL_PARAMETER: &str = "model: &crate::semantics_objects::ObjectSemantics,";
const PRODUCER_INITIALIZERS: &str = "    base.continuity.entry_ip = ENTRY_IP;\n    base.continuity.entry_stamp = InstanceStamp {\n        epoch: 7,\n        global: 8,\n        fault: 9,\n        file_slot_plus1: 3,\n        flags: STAMP_VALID,\n    };\n    base.continuity.return_stamp = base.continuity.entry_stamp;";
pub const NATIVE_PRODUCER_TEST_CHILD: &str =
    "src/semantics_objects/journal/native_producer_tests.rs";
const NATIVE_PRODUCER_MODULE: &str = "#[cfg(test)]\nmod native_producer_tests;";
const NATIVE_PRODUCER_NAME: &str = "native_producer_tests";
pub const ROOT_PROOF_TEST_CHILD: &str = "src/semantics_objects/journal/root_proof_tests.rs";
const ROOT_PROOF_MODULE: &str = "#[cfg(all(test, p11scope_journal_roots))]\nmod root_proof_tests;";
const ROOT_PROOF_NAME: &str = "root_proof_tests";
pub const JOINT_D4_BIRTHS_REACH_TEST_CHILD: &str =
    "src/inventory/semantics/joint/d4_births_reach_tests.rs";
const JOINT_D4_BIRTHS_REACH_PARENT: &str = "src/inventory/semantics/joint.rs";
const JOINT_D4_BIRTHS_REACH_MODULE: &str =
    "#[cfg(test)]\n#[path = \"joint/d4_births_reach_tests.rs\"]\nmod d4_births_reach;";
const JOINT_D4_BIRTHS_REACH_NAME: &str = "d4_births_reach";

/// The only native fixture inclusion is a unique direct top-level test item.
/// Comments/literals cannot supply it, and no preceding attribute may redirect it.
pub fn native_producer_test_child_is_isolated(source: &str) -> bool {
    test_child_is_isolated(source, NATIVE_PRODUCER_MODULE, NATIVE_PRODUCER_NAME)
}

fn test_child_is_isolated(source: &str, declaration: &str, name: &str) -> bool {
    let code = code_only(source);
    let mut declarations = source
        .match_indices(declaration)
        .filter(|(start, _)| code[*start..*start + declaration.len()] == *declaration.as_bytes());
    let Some((start, _)) = declarations.next() else {
        return false;
    };
    let preceding = &code[..start];
    let boundary = preceding
        .iter()
        .rev()
        .find(|byte| !byte.is_ascii_whitespace())
        .copied();
    let end = start + declaration.len();
    declarations.next().is_none()
        && balanced(preceding, b'{', b'}')
        && balanced(preceding, b'(', b')')
        && balanced(preceding, b'[', b']')
        && matches!(boundary, None | Some(b';' | b'}'))
        // Exclude only the verified exact declaration. A second spelling,
        // including a path/include alias or comment, revokes the exemption.
        && !source[..start].contains(name)
        && !source[end..].contains(name)
}

pub fn root_proof_test_child_is_isolated(source: &str) -> bool {
    test_child_is_isolated(source, ROOT_PROOF_MODULE, ROOT_PROOF_NAME)
}

pub fn root_proof_test_child_references_are_canonical(path: &str, source: &str) -> bool {
    if path == JOURNAL {
        root_proof_test_child_is_isolated(source)
    } else {
        !source.contains(ROOT_PROOF_NAME)
    }
}

pub fn joint_d4_births_reach_test_child_is_isolated(source: &str) -> bool {
    // The declaration carries a #[path] string literal, so the code-only
    // mask blanks part of it: match the masked template in masked code
    // (rejecting comment/literal decoys), then pin the raw spelling
    // (exact path) at that same span.
    let code = code_only(source);
    let masked = code_only(JOINT_D4_BIRTHS_REACH_MODULE);
    let mut matches = source
        .match_indices(JOINT_D4_BIRTHS_REACH_MODULE)
        .map(|(start, _)| start)
        .filter(|start| code[*start..].starts_with(&masked));
    let Some(start) = matches.next() else {
        return false;
    };
    let preceding = &code[..start];
    let boundary = preceding
        .iter()
        .rev()
        .find(|byte| !byte.is_ascii_whitespace())
        .copied();
    let end = start + JOINT_D4_BIRTHS_REACH_MODULE.len();
    matches.next().is_none()
        && balanced(preceding, b'{', b'}')
        && balanced(preceding, b'(', b')')
        && balanced(preceding, b'[', b']')
        && matches!(boundary, None | Some(b';' | b'}'))
        && !source[..start].contains(JOINT_D4_BIRTHS_REACH_NAME)
        && !source[end..].contains(JOINT_D4_BIRTHS_REACH_NAME)
}

/// Applied to every src file, including the parent and the private child.
pub fn joint_d4_births_reach_test_child_references_are_canonical(path: &str, source: &str) -> bool {
    if path == JOINT_D4_BIRTHS_REACH_PARENT {
        joint_d4_births_reach_test_child_is_isolated(source)
    } else {
        !source.contains(JOINT_D4_BIRTHS_REACH_NAME)
    }
}

/// Applied to every src file, including the parent and the private child.
pub fn native_producer_test_child_references_are_canonical(path: &str, source: &str) -> bool {
    if path == JOURNAL {
        native_producer_test_child_is_isolated(source)
    } else {
        !source.contains(NATIVE_PRODUCER_NAME)
    }
}

/// Exact shape-to-home authorization: each exempted shape masks only
/// in the single file that really holds it after the split, and the
/// fixture additionally requires the facade's test-only ancestry
/// proof. Every other file — any other module child, any new file —
/// gets the full gate: `journal_facade` is consulted only for the
/// fixture home and can authorize nothing elsewhere.
pub fn uses_private_record_fields(path: &str, source: &str, journal_facade: &str) -> bool {
    let mut scan = source.as_bytes().to_vec();
    if path == CORROBORATION_HOME
        && let Some((_, body)) = function(source, "end_agrees_with_begin", None)
        && source.matches(CORROBORATION).count() == 1
        && let Some(offset) = source[body.clone()].find(CORROBORATION)
    {
        let start = body.start + offset;
        let code = code_only(source);
        // Only the two direct, consecutive equality guards. No other part of
        // this function (or the journal) is exempt from the privacy scan.
        if balanced(&code[body.start..start], b'{', b'}')
            && code[start..start + CORROBORATION.len()] == *CORROBORATION.as_bytes()
        {
            scan[start..start + CORROBORATION.len()].fill(b' ');
        }
    }
    if path == JOURNAL_TESTS
        && fixture_home_ancestry_ok(journal_facade)
        && let Some(initializers) = producer_fixture_initializers_in_test_file(source)
    {
        scan[initializers].fill(b' ');
    }
    let scan = String::from_utf8(scan)
        .expect("only exact ASCII exceptions were masked")
        .replace("continuity_cuts", "")
        .replace("poll_records_to_position", "");
    [
        "entry_ip",
        "entry_stamp",
        "return_stamp",
        "poll_records",
        "decode_record",
    ]
    .iter()
    .any(|field| scan.contains(field))
        || scan.match_indices(".continuity").any(|(offset, field)| {
            scan[offset + field.len()..]
                .chars()
                .next()
                .is_none_or(|next| !next.is_alphanumeric() && next != '_')
        })
}

/// Proof that the fixture home is still the facade's unique exact
/// test-only child: the canonical declaration occurs exactly once as
/// code at top level, no second `mod tests` in any contiguous
/// spelling exists, and no path/include alias can smuggle the file
/// into production. The canonical declaration spells `mod tests;`
/// with no path, so any `tests.rs` outside comments is an alias.
/// Comments prove nothing; literals stay visible to the alias scan
/// since path spellings live in them. Known limitation (hardening
/// list): encoded spellings (`concat!`-split paths, `\u` escapes
/// in literals) evade this lexical scan; a same-name twin would
/// break the build instead. Nothing of that shape exists today,
/// and the closure-wide uniqueness backstop still trips on any
/// real duplicate of the shape.
pub fn fixture_home_ancestry_ok(facade: &str) -> bool {
    let code = code_only(facade);
    let mut declarations = facade
        .match_indices(TESTS_CHILD_DECLARATION)
        .filter(|(start, _)| {
            code[*start..*start + TESTS_CHILD_DECLARATION.len()]
                == *TESTS_CHILD_DECLARATION.as_bytes()
        });
    let Some((start, _)) = declarations.next() else {
        return false;
    };
    if declarations.next().is_some() {
        return false;
    }
    let preceding = &code[..start];
    let boundary = preceding
        .iter()
        .rev()
        .find(|byte| !byte.is_ascii_whitespace())
        .copied();
    if !(balanced(preceding, b'{', b'}')
        && balanced(preceding, b'(', b')')
        && balanced(preceding, b'[', b']')
        && matches!(boundary, None | Some(b';' | b'}')))
    {
        return false;
    }
    // No second `mod tests` item in any spelling: production twin,
    // nested copy or redirect. Identifier boundaries on both sides,
    // so `mod tests_foo` (a different module) neither hides nor trips.
    let mods = facade.match_indices("mod tests").filter(|(at, _)| {
        let end = *at + "mod tests".len();
        code[*at..end] == *"mod tests".as_bytes()
            && facade[..*at]
                .chars()
                .next_back()
                .is_none_or(|prev| !prev.is_alphanumeric() && prev != '_')
            && facade[end..]
                .chars()
                .next()
                .is_none_or(|next| !next.is_alphanumeric() && next != '_')
    });
    if mods.count() != 1 {
        return false;
    }
    // No alias mentioning the file: `#[path]`, include and concat
    // forms all spell `tests.rs` outside comments.
    let visible = uncommented(facade);
    !visible
        .windows("tests.rs".len())
        .any(|window| window == "tests.rs".as_bytes())
}

/// The split-out test module file holds the fixture at its top level:
/// a unique top-level helper with the known return and the unique
/// direct initializers. Test-only ancestry is proven separately by
/// `fixture_home_ancestry_ok` on the facade, which must authorize
/// this file before these initializers can mask anything.
fn producer_fixture_initializers_in_test_file(source: &str) -> Option<Span> {
    let code = code_only(source);
    let (signature, body) = function(source, "producer_agreement_pair", None)?;
    fixture_initializers_span(source, &code, signature, body)
}

/// Shared exact tail: the known tuple/array return, unique
/// initializers directly inside the body following the producer call.
/// Balanced delimiters exclude nested branches/callbacks/macros; the
/// statement boundary also excludes an unbraced closure body.
fn fixture_initializers_span(
    source: &str,
    code: &[u8],
    signature: Span,
    body: Span,
) -> Option<Span> {
    // The known tuple/array return belongs to this fixture. A block in a
    // different return type must not be mistaken for the helper's body.
    if source[signature.end + 1..body.start - 1].trim() != "-> ([u8; 224], [u8; 632])"
        || source.matches(PRODUCER_INITIALIZERS).count() != 1
    {
        return None;
    }
    let start = body.start + source[body.clone()].find(PRODUCER_INITIALIZERS)?;
    let end = start + PRODUCER_INITIALIZERS.len();
    let preceding = &code[body.start..start];
    // Only the exact direct initializer statements following the producer
    // call. Balanced delimiters exclude nested branches/callbacks/macros;
    // the statement boundary also excludes an unbraced closure body.
    (balanced(preceding, b'{', b'}')
        && balanced(preceding, b'(', b')')
        && balanced(preceding, b'[', b']')
        && preceding
            .iter()
            .rev()
            .find(|byte| !byte.is_ascii_whitespace())
            == Some(&b';')
        && code[start..end] == *PRODUCER_INITIALIZERS.as_bytes())
    .then_some(start..end)
}

/// The H7 transport path carries raw target words, so no `Serialize`
/// may appear anywhere on it — code or comments, root or split child.
pub fn transport_has_no_serialize(body: &str) -> bool {
    !body.contains("Serialize")
}

pub fn model_marker(path: &str, source: &str) -> Option<&'static str> {
    let mut scan = source.as_bytes().to_vec();
    if path == INPUT {
        let code = code_only(source);
        for name in [
            "deliver_joint_seal",
            "deliver_joint_failure",
            "after_joint_delivery",
            "deliver_joint_algorithm_failure_for_test",
            "deliver_joint_algorithm_seal_for_test",
        ] {
            let Some((signature, _)) = function(source, name, Some("impl CallerRegistry {")) else {
                continue;
            };
            // The legacy algorithm adapter is permitted only under its real,
            // directly attached test gate. Comments/literals cannot supply it.
            if let Some(header) = match name {
                "deliver_joint_algorithm_failure_for_test" => Some(
                    b"#[cfg(test)]\n    pub(crate) fn deliver_joint_algorithm_failure_for_test("
                        .as_slice(),
                ),
                "deliver_joint_algorithm_seal_for_test" => Some(
                    b"#[cfg(test)]\n    pub(crate) fn deliver_joint_algorithm_seal_for_test("
                        .as_slice(),
                ),
                _ => None,
            } {
                let preceding = &code[..signature.start];
                if !preceding.ends_with(header) {
                    continue;
                }
                let before_header = &preceding[..preceding.len() - header.len()];
                // Macro input can look like an item while an expansion strips
                // its attribute; the gate must be at real item depth.
                if !balanced(before_header, b'(', b')') || !balanced(before_header, b'[', b']') {
                    continue;
                }
            }
            let signature_text = &source[signature.clone()];
            if signature_text.matches(MODEL_PARAMETER).count() != 1 {
                continue;
            }
            let start = signature.start + signature_text.find(MODEL_PARAMETER).unwrap();
            // A direct borrowed parameter, not a nested callback type, return
            // type, body annotation or model constructor.
            if balanced(&code[signature.start..start], b'(', b')')
                && code[signature.start..start]
                    .iter()
                    .rev()
                    .find(|b| !b.is_ascii_whitespace())
                    == Some(&b',')
                && code[start..start + MODEL_PARAMETER.len()] == *MODEL_PARAMETER.as_bytes()
            {
                scan[start..start + MODEL_PARAMETER.len()].fill(b' ');
            }
        }
    }
    let scan = String::from_utf8(scan).expect("only ASCII model parameters were masked");
    [
        "ObjectDomain",
        "OriginFact",
        "RefCut",
        "CallToken",
        "CompleteInputPrefix",
        "ObjectSemantics",
    ]
    .into_iter()
    .find(|marker| scan.contains(marker))
}

/// Mask comments and literals for locating code spans; the actual forbidden
/// marker scans still inspect all other original text, as the old sentinels did.
fn code_only(source: &str) -> Vec<u8> {
    let bytes = source.as_bytes();
    let mut code = bytes.to_vec();
    let mut i = 0;
    while i < bytes.len() {
        let start = i;
        let mut end = None;
        if bytes[i..].starts_with(b"//") {
            end = Some(
                i + bytes[i..]
                    .iter()
                    .position(|b| *b == b'\n')
                    .unwrap_or(bytes.len() - i),
            );
        } else if bytes[i..].starts_with(b"/*") {
            let mut depth = 1;
            i += 2;
            while i < bytes.len() && depth != 0 {
                if bytes[i..].starts_with(b"/*") {
                    depth += 1;
                    i += 2;
                } else if bytes[i..].starts_with(b"*/") {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            end = Some(i);
        } else if bytes[i] == b'r' {
            let mut quote = i + 1;
            while bytes.get(quote) == Some(&b'#') {
                quote += 1;
            }
            if bytes.get(quote) == Some(&b'"') {
                let suffix = &bytes[i + 1..quote];
                let mut after = quote + 1;
                while after < bytes.len() {
                    if bytes[after] == b'"' && bytes[after + 1..].starts_with(suffix) {
                        break;
                    }
                    after += 1;
                }
                end = Some((after + 1 + suffix.len()).min(bytes.len()));
            }
        }
        if end.is_none() && bytes[start] == b'"' {
            i = start + 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            end = Some(i);
        } else if end.is_none() && bytes[start] == b'\'' {
            // A lifetime has no closing quote after its first character.
            let mut after = start + 1;
            if bytes.get(after) == Some(&b'\\') {
                after += 1;
                after += match bytes.get(after) {
                    Some(b'x') => 3,
                    Some(b'u') => bytes[after..]
                        .iter()
                        .position(|b| *b == b'}')
                        .map_or(1, |n| n + 1),
                    Some(_) => 1,
                    None => 0,
                };
            } else if let Some(ch) = source[after..].chars().next() {
                after += ch.len_utf8();
            }
            if bytes.get(after) == Some(&b'\'') {
                end = Some(after + 1);
            }
        }
        if let Some(end) = end {
            code[start..end].fill(b' ');
            i = end;
        } else {
            i = start + 1;
        }
    }
    code
}

/// Mask comments but keep literals: the alias scan must see `#[path]`
/// and `include!` spellings, which always live in string literals
/// that [`code_only`] blanks. String-aware (literals are skipped,
/// never treated as comment starts), mirroring [`code_only`]'s
/// literal shapes; only the two comment forms blank.
fn uncommented(source: &str) -> Vec<u8> {
    let bytes = source.as_bytes();
    let mut code = bytes.to_vec();
    let mut i = 0;
    while i < bytes.len() {
        let start = i;
        if bytes[i..].starts_with(b"//") {
            i += bytes[i..]
                .iter()
                .position(|b| *b == b'\n')
                .unwrap_or(bytes.len() - i);
            code[start..i].fill(b' ');
        } else if bytes[i..].starts_with(b"/*") {
            let mut depth = 1;
            i += 2;
            while i < bytes.len() && depth != 0 {
                if bytes[i..].starts_with(b"/*") {
                    depth += 1;
                    i += 2;
                } else if bytes[i..].starts_with(b"*/") {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            code[start..i].fill(b' ');
        } else if bytes[i] == b'r' {
            let mut quote = i + 1;
            while bytes.get(quote) == Some(&b'#') {
                quote += 1;
            }
            if bytes.get(quote) == Some(&b'"') {
                let suffix = &bytes[i + 1..quote];
                let mut after = quote + 1;
                while after < bytes.len() {
                    if bytes[after] == b'"' && bytes[after + 1..].starts_with(suffix) {
                        break;
                    }
                    after += 1;
                }
                i = (after + 1 + suffix.len()).min(bytes.len());
            } else {
                i += 1;
            }
        } else if bytes[i] == b'"' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
        } else if bytes[i] == b'\'' {
            let mut after = start + 1;
            if bytes.get(after) == Some(&b'\\') {
                after += 1;
                after += match bytes.get(after) {
                    Some(b'x') => 3,
                    Some(b'u') => bytes[after..]
                        .iter()
                        .position(|b| *b == b'}')
                        .map_or(1, |n| n + 1),
                    Some(_) => 1,
                    None => 0,
                };
            } else if let Some(ch) = source[after..].chars().next() {
                after += ch.len_utf8();
            }
            if bytes.get(after) == Some(&b'\'') {
                i = after + 1;
            } else {
                i = start + 1;
            }
        } else {
            i += 1;
        }
    }
    code
}

fn balanced(bytes: &[u8], open: u8, close: u8) -> bool {
    let mut depth = 0usize;
    for byte in bytes {
        if *byte == open {
            depth += 1;
        } else if *byte == close {
            let Some(left) = depth.checked_sub(1) else {
                return false;
            };
            depth = left;
        }
    }
    depth == 0
}

fn closing(code: &[u8], from: usize, open: u8, close: u8) -> Option<usize> {
    let mut depth = 0;
    for (offset, byte) in code.iter().enumerate().skip(from) {
        if *byte == open {
            depth += 1;
        } else if *byte == close {
            depth -= 1;
            if depth == 0 {
                return Some(offset);
            }
        }
    }
    None
}

type Span = std::ops::Range<usize>;

/// Recognize one uniquely named function in its exact top-level owner. This is
/// deliberately a narrow source sentinel, not a permissive Rust parser.
fn function(source: &str, name: &str, owner: Option<&str>) -> Option<(Span, Span)> {
    let code = code_only(source);
    let identifier = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
    let mut matches = source.match_indices("fn").filter_map(|(offset, _)| {
        if !code[offset..].starts_with(b"fn")
            || (offset > 0 && identifier(code[offset - 1]))
            || !code.get(offset + 2)?.is_ascii_whitespace()
        {
            return None;
        }
        let mut named = offset + 2;
        while code.get(named).is_some_and(u8::is_ascii_whitespace) {
            named += 1;
        }
        let after = named + name.len();
        (code[named..].starts_with(name.as_bytes())
            && code.get(after).is_none_or(|byte| !identifier(*byte)))
        .then_some((offset, after))
    });
    let (start, mut open) = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    // A function-shaped token tree inside a () or [] macro is not an item.
    if !balanced(&code[..start], b'(', b')') || !balanced(&code[..start], b'[', b']') {
        return None;
    }
    let mut outer = Vec::new();
    for (offset, byte) in code[..start].iter().enumerate() {
        match byte {
            b'{' => outer.push(offset),
            b'}' => {
                outer.pop()?;
            }
            _ => {}
        }
    }
    match owner {
        None if !outer.is_empty() => return None,
        Some(owner) => {
            if outer.len() != 1 {
                return None;
            }
            let end = outer[0] + 1;
            let begin = end.checked_sub(owner.len())?;
            if code[begin..end] != *owner.as_bytes() {
                return None;
            }
        }
        None => {}
    }
    while code.get(open).is_some_and(u8::is_ascii_whitespace) {
        open += 1;
    }
    if code.get(open) != Some(&b'(') {
        return None;
    }
    let close = closing(&code, open, b'(', b')')?;
    let mut body_open = close + 1;
    loop {
        // Tuple/array return types can contain semicolons. Only a body or
        // declaration delimiter outside those balanced groups decides here.
        match *code.get(body_open)? {
            b'(' => body_open = closing(&code, body_open, b'(', b')')? + 1,
            b'[' => body_open = closing(&code, body_open, b'[', b']')? + 1,
            b'{' => break,
            b';' | b'}' => return None,
            _ => body_open += 1,
        }
    }
    let body_close = closing(&code, body_open, b'{', b'}')?;
    Some((open + 1..close, body_open + 1..body_close))
}
