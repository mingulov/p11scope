//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Source sentinels shared with a standalone, dependency-free regression seam.

// One declaration per test binary (at the crate root): including the
// helper here as well trips clippy::duplicate_mod.
use super::split_sources;

const JOURNAL: &str = "src/semantics_objects/journal.rs";
const JOURNAL_TESTS: &str = "src/semantics_objects/journal/tests.rs";
/// Sole authorized home of the corroboration shape: the file that
/// really holds `end_agrees_with_begin` after the split.
const CORROBORATION_HOME: &str = "src/semantics_objects/journal/ingest.rs";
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

#[cfg(test)]
mod tests {
    use super::*;

    const JOURNAL: &str = "src/semantics_objects/journal.rs";
    const INPUT: &str = "src/discovery/caller_registry/instance_input.rs";
    const GUARDS: &str = "    if base.continuity.entry_ip != begin.entry_ip() {\n        return false;\n    }\n    if !stamp_agrees(&base.continuity.entry_stamp, &begin.entry_stamp()) {\n        return false;\n    }";
    const FIXTURE_INITIALIZERS: &str = "    base.continuity.entry_ip = ENTRY_IP;\n    base.continuity.entry_stamp = InstanceStamp {\n        epoch: 7,\n        global: 8,\n        fault: 9,\n        file_slot_plus1: 3,\n        flags: STAMP_VALID,\n    };\n    base.continuity.return_stamp = base.continuity.entry_stamp;";
    // Literal oracles for the production shape-to-home pins: the pin
    // test below asserts these still name the production homes.
    const CORROBORATION_HOME: &str = "src/semantics_objects/journal/ingest.rs";
    const FIXTURE_HOME: &str = "src/semantics_objects/journal/tests.rs";
    const TESTS_DECLARATION: &str = "#[cfg(test)]\npub(crate) mod tests;";
    // The facade text is consulted only for the fixture home. Tests
    // pass this for every other path to pin that no facade content
    // can authorize (or excuse) anything outside that one file.
    const NO_FACADE: &str = "";
    /// Golden member list: the full recursive file-backed module
    /// tree of the journal facade in pre-order declaration order
    /// (facade first, each subtree right after its parent).
    /// `#[path]` reaches `joint_driver.rs` and its origin/raw-disposition children;
    /// `root_proof_tests.rs` reaches cross-crate `journal_roots.rs`.
    /// Lives here (not in `src/`) because the `src` walk forbids
    /// the isolated test-child names outside their canonical sites;
    /// the self-check pins the declaration enumeration and the
    /// files on disk equal to this list.
    const JOURNAL_MODULE_FILES: [&str; 21] = [
        "src/semantics_objects/journal.rs",
        "src/semantics_objects/journal/joint_audit.rs",
        "src/semantics_objects/joint_driver.rs",
        "src/semantics_objects/joint_driver/collected_call_origin.rs",
        "src/semantics_objects/tests/raw_disposition_tests.rs",
        "src/semantics_objects/journal/leaves.rs",
        "src/semantics_objects/journal/native_producer_tests.rs",
        "src/semantics_objects/journal/reservations.rs",
        "src/semantics_objects/journal/root_proof_tests.rs",
        "crates/ebpf/src/journal_roots.rs",
        "src/semantics_objects/journal/seal_inputs.rs",
        "src/semantics_objects/journal/seal_replay.rs",
        "src/semantics_objects/journal/adapter.rs",
        "src/semantics_objects/journal/audit.rs",
        "src/semantics_objects/journal/births.rs",
        "src/semantics_objects/journal/ingest.rs",
        "src/semantics_objects/journal/seal.rs",
        "src/semantics_objects/journal/settle.rs",
        "src/semantics_objects/journal/taint.rs",
        "src/semantics_objects/journal/ledger.rs",
        "src/semantics_objects/journal/tests.rs",
    ];
    /// Golden members outside userspace jurisdiction: the userspace
    /// privacy predicate still trips on plants there (mechanical),
    /// but its verdict on their real tokens is not pinned (the
    /// scripted-binding guard scans them; the src walker never
    /// visits crates/). Exactly this set skips the truth table.
    const NON_USERSPACE_MEMBERS: [&str; 1] = ["crates/ebpf/src/journal_roots.rs"];

    fn journal() -> String {
        std::fs::read_to_string(JOURNAL).expect("read real journal")
    }

    fn ingest() -> String {
        std::fs::read_to_string(CORROBORATION_HOME).expect("read real ingest child")
    }

    fn fixture_child() -> String {
        std::fs::read_to_string(FIXTURE_HOME).expect("read real fixture child")
    }

    fn input() -> String {
        split_sources::read(INPUT).to_owned()
    }

    /// Routing pin: the evidence-adapter input covers moved code, not
    /// just the residual root. `apply_instance` lives in a split child;
    /// if the read ever reverts to the root alone, this fails instead
    /// of the absence scans below passing on a partial scan.
    #[test]
    fn input_reads_split_children() {
        assert!(input().contains("fn apply_instance"));
    }

    /// Killing test (F1): an H9-model violation physically located in
    /// a split child file must be detected through the closure read.
    #[test]
    fn model_marker_catches_violation_in_split_child_fixture() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("root.rs"), "// ROOT\nmod child;\n").expect("write");
        std::fs::create_dir_all(dir.path().join("root")).expect("mkdir");
        std::fs::write(
            dir.path().join("root/child.rs"),
            "//! split-from: root.rs\nfn evil() {\n    let _ = crate::semantics_objects::ObjectSemantics::default();\n}\n",
        )
        .expect("write");
        let chunks =
            split_sources::read_chunks_at(dir.path(), "root.rs").expect("fixture validates");
        let closure = split_sources::join_chunk_texts(&chunks);
        assert!(model_marker(INPUT, &closure).is_some());
    }

    /// Killing test (F1): a `Serialize` mention in a split child file
    /// must fail the transport redaction predicate through the closure.
    #[test]
    fn transport_serialize_check_catches_child_fixture() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("root.rs"), "// ROOT\nmod child;\n").expect("write");
        std::fs::create_dir_all(dir.path().join("root")).expect("mkdir");
        std::fs::write(
            dir.path().join("root/child.rs"),
            "//! split-from: root.rs\nfn evil() {}\n#[derive(Serialize)]\nstruct Leaky;\n",
        )
        .expect("write");
        let chunks =
            split_sources::read_chunks_at(dir.path(), "root.rs").expect("fixture validates");
        let closure = split_sources::join_chunk_texts(&chunks);
        assert!(!transport_has_no_serialize(&closure));
    }

    const NATIVE_CHILD_DECLARATION: &str = "#[cfg(test)]\nmod native_producer_tests;";

    #[test]
    fn root_proof_child_requires_both_real_direct_gates() {
        let source = journal();
        assert!(root_proof_test_child_is_isolated(&source));
        assert!(root_proof_test_child_references_are_canonical(
            JOURNAL, &source
        ));
        let child = std::fs::read_to_string(ROOT_PROOF_TEST_CHILD).unwrap();
        assert!(root_proof_test_child_references_are_canonical(
            ROOT_PROOF_TEST_CHILD,
            &child
        ));
        assert!(uses_private_record_fields(
            ROOT_PROOF_TEST_CHILD,
            &child,
            NO_FACADE
        ));
        for mutant in [
            ROOT_PROOF_MODULE.replace("all(test, p11scope_journal_roots)", "test"),
            ROOT_PROOF_MODULE.replace(
                "all(test, p11scope_journal_roots)",
                "p11scope_journal_roots",
            ),
            format!("{ROOT_PROOF_MODULE}\n{ROOT_PROOF_MODULE}"),
            format!("// {}", ROOT_PROOF_MODULE.replace('\n', "\n// ")),
            format!("const DECOY: &str = r#\"{ROOT_PROOF_MODULE}\"#;"),
            format!("mod nested {{\n{ROOT_PROOF_MODULE}\n}}"),
            format!("macro_rules! hidden {{ () => {{\n{ROOT_PROOF_MODULE}\n}} }}"),
            format!("#[path = \"journal/root_proof_tests.rs\"]\n{ROOT_PROOF_MODULE}"),
            format!("#[cfg(any())]\n{ROOT_PROOF_MODULE}"),
            format!("fn wrapper() {{\n{ROOT_PROOF_MODULE}\n}}"),
        ] {
            let changed = source.replace(ROOT_PROOF_MODULE, &mutant);
            assert!(!root_proof_test_child_is_isolated(&changed));
            assert!(!root_proof_test_child_references_are_canonical(
                JOURNAL, &changed
            ));
        }
    }

    #[test]
    fn root_proof_child_has_no_other_source_reference_or_path_exemption() {
        for path in [
            JOURNAL,
            ROOT_PROOF_TEST_CHILD,
            "src/lib.rs",
            "src/semantics_objects/journal/production.rs",
            "src/semantics_objects/journal/root_proof_tests_helpers.rs",
            "src/semantics_objects/journal/root_proof_tests/other.rs",
        ] {
            for reference in [
                "mod root_proof_tests;",
                "#[path = \"journal/root_proof_tests.rs\"] mod alias;",
                "include!(\"root_proof_tests.rs\");",
                "include!(concat!(\"journal/\", \"root_proof_tests.rs\"));",
            ] {
                let source = if path == JOURNAL {
                    format!("{}\n{reference}", journal())
                } else {
                    reference.to_owned()
                };
                assert!(!root_proof_test_child_references_are_canonical(
                    path, &source
                ));
            }
            if path != JOURNAL {
                assert!(root_proof_test_child_references_are_canonical(
                    path,
                    "mod ordinary;"
                ));
            }
        }
    }

    #[test]
    fn native_producer_child_has_exact_real_test_ancestry() {
        assert_eq!(
            NATIVE_PRODUCER_TEST_CHILD,
            "src/semantics_objects/journal/native_producer_tests.rs"
        );
        assert!(native_producer_test_child_is_isolated(&journal()));
        assert!(native_producer_test_child_references_are_canonical(
            JOURNAL,
            &journal()
        ));
        let child = std::fs::read_to_string(NATIVE_PRODUCER_TEST_CHILD).unwrap();
        assert!(uses_private_record_fields(
            NATIVE_PRODUCER_TEST_CHILD,
            &child,
            NO_FACADE
        ));
        assert!(native_producer_test_child_references_are_canonical(
            NATIVE_PRODUCER_TEST_CHILD,
            &child
        ));
    }

    #[test]
    fn joint_d4_births_reach_child_has_exact_real_test_ancestry() {
        assert_eq!(
            JOINT_D4_BIRTHS_REACH_TEST_CHILD,
            "src/inventory/semantics/joint/d4_births_reach_tests.rs"
        );
        let parent = std::fs::read_to_string(JOINT_D4_BIRTHS_REACH_PARENT).unwrap();
        assert!(joint_d4_births_reach_test_child_is_isolated(&parent));
        assert!(joint_d4_births_reach_test_child_references_are_canonical(
            JOINT_D4_BIRTHS_REACH_PARENT,
            &parent
        ));
        let child = std::fs::read_to_string(JOINT_D4_BIRTHS_REACH_TEST_CHILD).unwrap();
        assert!(uses_private_record_fields(
            JOINT_D4_BIRTHS_REACH_TEST_CHILD,
            &child,
            NO_FACADE
        ));
        assert!(joint_d4_births_reach_test_child_references_are_canonical(
            JOINT_D4_BIRTHS_REACH_TEST_CHILD,
            &child
        ));
        for (case, changed) in [
            (
                "missing gate",
                parent.replace("#[cfg(test)]\n#[path", "#[path"),
            ),
            (
                "production gate",
                parent.replace("cfg(test)", "cfg(not(test))"),
            ),
            (
                "wrong path",
                parent.replace(
                    "joint/d4_births_reach_tests.rs",
                    "joint/d4_births_reach_other.rs",
                ),
            ),
            (
                "duplicate declaration",
                format!("{parent}\n{JOINT_D4_BIRTHS_REACH_MODULE}"),
            ),
            (
                "nested declaration",
                format!("fn wrapper() {{\n{JOINT_D4_BIRTHS_REACH_MODULE}\n}}"),
            ),
            (
                "second reference",
                format!("{parent}\nmod d4_births_reach {{}}"),
            ),
        ] {
            assert!(
                !joint_d4_births_reach_test_child_is_isolated(&changed),
                "{case}"
            );
            assert!(
                !joint_d4_births_reach_test_child_references_are_canonical(
                    JOINT_D4_BIRTHS_REACH_PARENT,
                    &changed
                ),
                "{case}"
            );
        }
        for path in [
            "src/lib.rs",
            "src/inventory/semantics/joint.rs",
            "src/inventory/semantics/joint/other.rs",
            JOINT_D4_BIRTHS_REACH_TEST_CHILD,
        ] {
            assert!(
                !joint_d4_births_reach_test_child_references_are_canonical(
                    path,
                    "include!(\"d4_births_reach_tests.rs\");"
                ),
                "{path}"
            );
        }
    }

    #[test]
    fn native_producer_child_refuses_decoy_duplicate_and_nested_gates() {
        let source = format!("mod previous;\n{NATIVE_CHILD_DECLARATION}\nmod next;\n");
        assert!(native_producer_test_child_is_isolated(&source));
        for (case, changed) in [
            ("missing gate", source.replace("#[cfg(test)]\n", "")),
            (
                "production gate",
                source.replace("cfg(test)", "cfg(not(test))"),
            ),
            (
                "comment gate",
                source.replace("#[cfg(test)]", "/* #[cfg(test)] */"),
            ),
            (
                "literal gate",
                source.replace("#[cfg(test)]", "#[doc = \"#[cfg(test)]\"]"),
            ),
            ("comment declaration", format!("/* {source} */")),
            (
                "literal declaration",
                format!("const DECOY: &str = r####\"{source}\"####;"),
            ),
            (
                "duplicate declaration",
                format!("{source}\n{NATIVE_CHILD_DECLARATION}"),
            ),
            (
                "duplicate production declaration",
                format!("{source}\nmod native_producer_tests;"),
            ),
            (
                "duplicate commented declaration",
                format!("{source}\n/* {NATIVE_CHILD_DECLARATION} */"),
            ),
            ("nested module", format!("mod nested {{\n{source}\n}}")),
            ("nested function", format!("fn nested() {{\n{source}\n}}")),
            (
                "path override",
                source.replace(
                    NATIVE_CHILD_DECLARATION,
                    &format!("#[path = \"other.rs\"]\n{NATIVE_CHILD_DECLARATION}"),
                ),
            ),
        ] {
            assert!(!native_producer_test_child_is_isolated(&changed), "{case}");
            assert!(
                !native_producer_test_child_references_are_canonical(JOURNAL, &changed),
                "{case}"
            );
        }
        for (open, close) in [('(', ')'), ('[', ']'), ('{', '}')] {
            let changed = format!("strip_gate!{open}\n{source}\n{close};");
            assert!(
                !native_producer_test_child_is_isolated(&changed),
                "macro {open}"
            );
            assert!(
                !native_producer_test_child_references_are_canonical(JOURNAL, &changed),
                "macro {open}"
            );
        }
    }

    #[test]
    fn native_producer_child_rejects_every_other_reference_site() {
        for path in [
            JOURNAL,
            NATIVE_PRODUCER_TEST_CHILD,
            "src/lib.rs",
            "src/render.rs",
            "src/semantics_objects/journal/other.rs",
        ] {
            for reference in [
                "mod native_producer_tests;",
                NATIVE_CHILD_DECLARATION,
                "#[path = \"journal/native_producer_tests.rs\"]\nmod alias;",
                "#[path = \"./journal/../journal/native_producer_tests.rs\"]\nmod alias;",
                "include!(\"native_producer_tests.rs\");",
                "include!(concat!(\"journal/\", \"native_producer_tests.rs\"));",
                "// unmatched quote: \"\ninclude!(\"native_producer_tests.rs\");",
            ] {
                if path == JOURNAL && reference == NATIVE_CHILD_DECLARATION {
                    continue;
                }
                let source = if path == JOURNAL {
                    format!("{NATIVE_CHILD_DECLARATION}\n{reference}")
                } else {
                    reference.to_owned()
                };
                assert!(
                    !native_producer_test_child_references_are_canonical(path, &source),
                    "{path}: {reference}"
                );
            }
        }
        for path in [
            "src/semantics_objects/journal/native_producer_tests_helpers.rs",
            "src/semantics_objects/journal/native_producer_tests/other.rs",
            "src/semantics_objects/journal/producer.rs",
            "src/render.rs",
        ] {
            assert!(
                uses_private_record_fields(path, "record.entry_ip", NO_FACADE),
                "{path}"
            );
            assert!(
                !native_producer_test_child_references_are_canonical(
                    path,
                    NATIVE_CHILD_DECLARATION
                ),
                "{path}"
            );
            assert!(
                native_producer_test_child_references_are_canonical(path, "mod ordinary;"),
                "{path}"
            );
        }
    }

    /// Backstop: the fixture initializer shape occurs exactly once
    /// in the whole canonical module closure, in the fixture home and
    /// nowhere else. Per-file counts pin the location, so an exact
    /// duplicate in any other child trips here as well as in the walk.
    #[test]
    fn fixture_initializers_are_unique_to_the_canonical_fixture_home() {
        let mut total = 0;
        for chunk in split_sources::module_chunks(&JOURNAL_MODULE_FILES) {
            let count = chunk.text.matches(FIXTURE_INITIALIZERS).count();
            let expected = usize::from(chunk.file == FIXTURE_HOME);
            assert_eq!(count, expected, "{} holds the fixture shape", chunk.file);
            total += count;
        }
        assert_eq!(total, 1);
    }

    /// The file-shaped fixture masks only under the facade's exact
    /// test-only ancestry: the real facade authorizes the real
    /// fixture child, and every gate removal, weakening, redirect,
    /// duplication or alias revokes the exemption. Each old wrapped
    /// ancestry mutant has its split-file replacement here.
    #[test]
    fn fixture_home_requires_facade_test_only_ancestry() {
        let facade = journal();
        let child = fixture_child();
        assert!(fixture_home_ancestry_ok(&facade));
        assert!(!uses_private_record_fields(FIXTURE_HOME, &child, &facade));
        // The facade authorizes nothing outside the fixture home, and
        // an empty facade authorizes nothing at all.
        for path in [
            "src/render.rs",
            "src/output.rs",
            "src/semantics_objects/other.rs",
            JOURNAL,
            CORROBORATION_HOME,
        ] {
            assert!(uses_private_record_fields(path, &child, &facade), "{path}");
            assert!(
                uses_private_record_fields(path, &child, NO_FACADE),
                "{path} without facade"
            );
        }
        assert!(uses_private_record_fields(FIXTURE_HOME, &child, NO_FACADE));
        // A comment merely mentioning the file proves nothing either
        // way, while any literal mention trips fail-closed (a literal
        // can hide an include path).
        let noted = format!("{facade}\n// the fixture lives in journal/tests.rs\n");
        assert!(fixture_home_ancestry_ok(&noted));
        let quoted = format!("{facade}\nconst NOTE: &str = \"see journal/tests.rs\";\n");
        assert!(!fixture_home_ancestry_ok(&quoted));
        for (case, changed) in [
            ("missing gate", facade.replace("#[cfg(test)]\n", "")),
            (
                "production gate",
                facade.replace("#[cfg(test)]", "#[cfg(not(test))]"),
            ),
            (
                "weakened gate",
                facade.replace(TESTS_DECLARATION, "#[cfg(any())]\npub(crate) mod tests;"),
            ),
            (
                "comment gate",
                facade.replace("#[cfg(test)]", "/* #[cfg(test)] */"),
            ),
            (
                "literal gate",
                facade.replace("#[cfg(test)]", "#[doc = \"#[cfg(test)]\"]"),
            ),
            (
                "redirected with path",
                facade.replace(
                    TESTS_DECLARATION,
                    "#[path = \"journal/tests.rs\"]\n#[cfg(test)]\npub(crate) mod tests;",
                ),
            ),
            (
                "duplicate declaration",
                format!("{facade}\n{TESTS_DECLARATION}"),
            ),
            ("production twin", format!("{facade}\nmod tests;")),
            (
                "production alias",
                format!("{facade}\n#[path = \"journal/tests.rs\"]\nmod tests_alias;"),
            ),
            (
                "include alias",
                format!("{facade}\ninclude!(\"journal/tests.rs\");"),
            ),
            (
                "nested declaration",
                format!("fn wrapper() {{\n{TESTS_DECLARATION}\n}}"),
            ),
            ("comment facade", format!("/* {facade} */")),
            (
                "literal facade",
                format!("const HIDDEN: &str = r####\"{facade}\"####;"),
            ),
        ] {
            assert!(!fixture_home_ancestry_ok(&changed), "{case}");
            assert!(
                uses_private_record_fields(FIXTURE_HOME, &child, &changed),
                "{case}"
            );
        }
        for (open, close) in [('(', ')'), ('[', ']'), ('{', '}')] {
            let changed = format!("strip_test_gate!{open}\n{facade}\n{close};");
            assert!(!fixture_home_ancestry_ok(&changed), "facade macro {open}");
            assert!(
                uses_private_record_fields(FIXTURE_HOME, &child, &changed),
                "facade macro {open}"
            );
        }
    }

    #[test]
    fn producer_fixture_exception_cannot_authorize_other_or_nested_private_uses() {
        let source = fixture_child();
        let facade = journal();
        for (case, replacement) in [
            (
                "nested branch",
                format!("        if ready {{\n{FIXTURE_INITIALIZERS}\n        }}"),
            ),
            (
                "nested callback",
                format!("        let callback = || {{\n{FIXTURE_INITIALIZERS}\n        }};"),
            ),
            (
                "unbraced callback",
                format!("        let callback = ||\n{FIXTURE_INITIALIZERS}"),
            ),
            (
                "nested helper",
                format!("        fn nested() {{\n{FIXTURE_INITIALIZERS}\n        }}"),
            ),
            (
                "duplicate initializers",
                format!("{FIXTURE_INITIALIZERS}\n{FIXTURE_INITIALIZERS}"),
            ),
            (
                "other initializer",
                FIXTURE_INITIALIZERS.replace("= ENTRY_IP;", "= other_ip;"),
            ),
            (
                "render",
                format!("{FIXTURE_INITIALIZERS}\n        render(base.continuity.entry_ip);"),
            ),
            (
                "private record read",
                format!("{FIXTURE_INITIALIZERS}\n        let value = record.return_stamp;"),
            ),
            (
                "whole continuity read",
                format!("{FIXTURE_INITIALIZERS}\n        let value = base.continuity;"),
            ),
            (
                "comment initializers",
                format!("/*\n{FIXTURE_INITIALIZERS}\n*/"),
            ),
            (
                "literal initializers",
                format!("        let text = r####\"{FIXTURE_INITIALIZERS}\"####;"),
            ),
        ] {
            let changed = source.replace(FIXTURE_INITIALIZERS, &replacement);
            assert!(
                uses_private_record_fields(FIXTURE_HOME, &changed, &facade),
                "{case}"
            );
        }
        for (open, close) in [('(', ')'), ('[', ']'), ('{', '}')] {
            let replacement =
                format!("        initializer!{open}\n{FIXTURE_INITIALIZERS}\n{close};");
            let changed = source.replace(FIXTURE_INITIALIZERS, &replacement);
            assert!(
                uses_private_record_fields(FIXTURE_HOME, &changed, &facade),
                "initializer macro {open}"
            );
        }
        for added in [
            "fn render(record: Record) { render(record.entry_ip); }",
            "fn other(record: Record) { let raw = record.continuity; }",
        ] {
            assert!(uses_private_record_fields(
                FIXTURE_HOME,
                &format!("{source}\n{added}"),
                &facade
            ));
        }
    }

    /// The split-out test module file authorizes only its exact
    /// fixture shape: a unique top-level helper with the known
    /// return and the unique direct initializers.
    #[test]
    fn test_file_fixture_exception_rejects_broken_shapes() {
        let real = fixture_child();
        let facade = journal();
        assert!(
            !uses_private_record_fields(FIXTURE_HOME, &real, &facade),
            "the real test file masks exactly"
        );
        for (case, changed) in [
            (
                "different return",
                real.replace("-> ([u8; 224], [u8; 632])", "-> ([u8; 225], [u8; 632])"),
            ),
            (
                "duplicate initializers",
                real.replace(
                    FIXTURE_INITIALIZERS,
                    &format!("{FIXTURE_INITIALIZERS}\n{FIXTURE_INITIALIZERS}"),
                ),
            ),
            (
                "renamed helper",
                real.replace("fn producer_agreement_pair(", "fn other_fixture("),
            ),
            (
                "other initializer",
                real.replace("= ENTRY_IP;", "= other_ip;"),
            ),
        ] {
            assert!(
                uses_private_record_fields(FIXTURE_HOME, &changed, &facade),
                "{case}"
            );
        }
        // The exact real shape authorizes only its home: a foreign
        // path and a new unlisted journal child both get the full
        // gate, with or without the real facade.
        for path in [
            "src/semantics_objects/other.rs",
            "src/semantics_objects/journal/unlisted_child.rs",
        ] {
            assert!(uses_private_record_fields(path, &real, &facade), "{path}");
            assert!(
                uses_private_record_fields(path, &real, NO_FACADE),
                "{path} without facade"
            );
        }
    }

    #[test]
    fn function_locator_handles_the_actual_array_return_without_accepting_declarations() {
        let child = fixture_child();
        let (_, body) = function(&child, "producer_agreement_pair", None)
            .expect("the real array-return helper has a body");
        assert!(child[body].contains(FIXTURE_INITIALIZERS));
        let home = ingest();
        let (_, body) = function(&home, "end_agrees_with_begin", None)
            .expect("the real corroboration helper has a body");
        assert!(home[body].contains(GUARDS));
        assert!(
            function(
                "fn declaration() -> ([u8; 224], [u8; 632]);",
                "declaration",
                None
            )
            .is_none()
        );
        for (open, close) in [('(', ')'), ('[', ']'), ('{', '}')] {
            let source = format!("item!{open}fn direct() -> bool {{ true }}{close}");
            assert!(function(&source, "direct", None).is_none());
        }
    }

    /// The real userspace module set, scanned per physical file
    /// with its correct path: every golden file is clean except the
    /// two allowlisted test children, which the gate-level allowlist
    /// (not an exemption) authorizes. Members outside userspace
    /// jurisdiction skip this table (their real tokens are another
    /// domain's business) but stay covered by plants. This is the
    /// executable site table: one row per userspace file, each row's
    /// expectation pinned here.
    #[test]
    fn real_journal_has_only_internal_corroboration_reads() {
        let facade = journal();
        for file in JOURNAL_MODULE_FILES {
            if NON_USERSPACE_MEMBERS.contains(&file) {
                continue;
            }
            let text = std::fs::read_to_string(file).expect("read real module file");
            let uses = uses_private_record_fields(file, &text, &facade);
            let expected = file == NATIVE_PRODUCER_TEST_CHILD || file == ROOT_PROOF_TEST_CHILD;
            assert_eq!(uses, expected, "{file}");
        }
    }

    /// Source text for one guard path: the split closure for INPUT (a
    /// split root since C2), the file itself otherwise. INPUT must stay
    /// routed: a root-only read would miss violations hiding in split
    /// children while the absence scan stays green.
    fn transport_source(path: &str) -> String {
        if path == INPUT {
            split_sources::read(INPUT).to_owned()
        } else {
            std::fs::read_to_string(path).expect("read real transport source")
        }
    }

    #[test]
    fn real_transport_has_only_borrowed_joint_callback_parameters() {
        for path in [
            "src/events.rs",
            "src/semantic_capture.rs",
            INPUT,
            "src/discovery/inventory_coordinator/semantics.rs",
        ] {
            let source = transport_source(path);
            assert_eq!(model_marker(path, &source), None, "{path}");
        }
    }

    /// Routing pin: the guard's INPUT text covers moved code, not just
    /// the residual root. `apply_instance` lives in a split child; if
    /// the read ever reverts to the root alone, this fails instead of
    /// the absence scan passing on a partial scan.
    #[test]
    fn joint_callback_guard_reads_split_children() {
        assert!(transport_source(INPUT).contains("fn apply_instance"));
    }

    /// Killing test (F2): a model marker planted in a split child file
    /// must be detected through the closure read the guard uses.
    #[test]
    fn joint_callback_guard_catches_marker_in_split_child_fixture() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("root.rs"), "// ROOT\nmod joint_delivery;\n")
            .expect("write");
        std::fs::create_dir_all(dir.path().join("root")).expect("mkdir");
        std::fs::write(
            dir.path().join("root/joint_delivery.rs"),
            "//! split-from: root.rs\nfn deliver() {}\n\nenum ObjectDomain { InjectedInChild }\n",
        )
        .expect("write");
        let chunks =
            split_sources::read_chunks_at(dir.path(), "root.rs").expect("fixture validates");
        let closure = split_sources::join_chunk_texts(&chunks);
        assert!(
            closure.contains("InjectedInChild"),
            "closure carries the child bytes"
        );
        assert_eq!(model_marker(INPUT, &closure), Some("ObjectDomain"));
    }

    #[test]
    fn private_guard_exception_cannot_authorize_other_consumers() {
        let source = ingest();
        let facade = journal();
        assert!(!uses_private_record_fields(
            CORROBORATION_HOME,
            &source,
            NO_FACADE
        ));
        for path in [
            "src/render.rs",
            "src/output.rs",
            "src/semantics_objects/other.rs",
            JOURNAL,
            FIXTURE_HOME,
            "src/semantics_objects/journal/leaves.rs",
            "src/semantics_objects/journal/unlisted_child.rs",
        ] {
            assert!(uses_private_record_fields(path, &source, &facade), "{path}");
        }
        for (case, changed) in [
            (
                "renamed consumer",
                source.replace("fn end_agrees_with_begin(", "fn other_consumer("),
            ),
            (
                "extra render",
                source.replace(
                    GUARDS,
                    &format!("{GUARDS}\n    render(base.continuity.entry_ip);"),
                ),
            ),
            (
                "return true",
                source.replace(
                    "return false;\n    }\n    if !stamp_agrees",
                    "return true;\n    }\n    if !stamp_agrees",
                ),
            ),
            (
                "equality guard",
                source.replace("entry_ip != begin", "entry_ip == begin"),
            ),
            (
                "leaked entry stamp",
                format!("{source}\nfn leak() {{ render(record.entry_stamp); }}"),
            ),
            (
                "leaked return stamp",
                format!("{source}\nfn leak() {{ render(record.return_stamp); }}"),
            ),
            (
                "leaked continuity",
                format!("{source}\nfn leak() {{ render(record.continuity); }}"),
            ),
            (
                "decoding consumer",
                format!("{source}\nfn leak() {{ let _ = decode_record(bytes); }}"),
            ),
            (
                "duplicate helper",
                format!("{source}\nfn end_agrees_with_begin() {{}}"),
            ),
        ] {
            assert!(
                uses_private_record_fields(CORROBORATION_HOME, &changed, NO_FACADE),
                "{case}"
            );
        }
    }

    #[test]
    fn borrowed_model_exception_cannot_authorize_bodies_or_other_callbacks() {
        let source = input();
        for path in [
            "src/events.rs",
            "src/semantic_capture.rs",
            "src/discovery/inventory_coordinator/semantics.rs",
        ] {
            assert!(model_marker(path, &source).is_some(), "{path}");
        }
        for changed in [
            source.replace("fn deliver_joint_seal(", "fn another_callback("),
            source.replace("model: &crate::semantics_objects::ObjectSemantics,", "model: crate::semantics_objects::ObjectSemantics,"),
            source.replace("model: &crate::semantics_objects::ObjectSemantics,", "model: &mut crate::semantics_objects::ObjectSemantics,"),
            source.replace("let was_joint =", "let _ = crate::semantics_objects::ObjectSemantics::default();\n        let was_joint ="),
            source.replace("let was_joint =", "let _: Option<crate::semantics_objects::ObjectSemantics> = None;\n        let was_joint ="),
            source.replace("let now_joint = self", "let _: Option<crate::semantics_objects::ObjectSemantics> = None;\n        let now_joint = self"),
            source.replace(
                ") -> crate::semantics_key_use::SealApplyOutcome {",
                ") -> crate::semantics_objects::ObjectSemantics {",
            ),
            format!("{source}\nfn deliver_joint_seal() {{}}"),
            format!("{source}\nfn transport(model: &crate::semantics_objects::ObjectSemantics) {{}}"),
        ] {
            assert!(model_marker(INPUT, &changed).is_some());
        }
        for marker in [
            "ObjectDomain",
            "OriginFact",
            "RefCut",
            "CallToken",
            "CompleteInputPrefix",
        ] {
            let changed = source.replace(
                "let was_joint =",
                &format!("let _ = {marker}::new();\n        let was_joint ="),
            );
            assert_eq!(model_marker(INPUT, &changed), Some(marker));
        }
    }

    #[test]
    fn corroboration_must_be_unique_direct_code_in_the_top_level_function() {
        let mut total = 0;
        for chunk in split_sources::module_chunks(&JOURNAL_MODULE_FILES) {
            let count = chunk.text.matches(CORROBORATION).count();
            let expected = usize::from(chunk.file == CORROBORATION_HOME);
            assert_eq!(count, expected, "{} holds the guard shape", chunk.file);
            total += count;
        }
        assert_eq!(total, 1);
        let source = ingest();
        for (case, changed) in [
            (
                "duplicate guards",
                source.replace(GUARDS, &format!("{GUARDS}\n{GUARDS}")),
            ),
            (
                "nested guards",
                source.replace(GUARDS, &format!("    if false {{\n{GUARDS}\n    }}")),
            ),
            ("wrapped home", format!("fn wrapper() {{\n{source}\n}}")),
            (
                "commented guards",
                source.replace(GUARDS, &format!("/*\n{GUARDS}\n*/")),
            ),
        ] {
            assert!(
                uses_private_record_fields(CORROBORATION_HOME, &changed, NO_FACADE),
                "{case}"
            );
        }
    }

    #[test]
    fn borrowed_parameters_must_be_unique_direct_code_in_the_registry_impl() {
        let source = input();
        for changed in [
            source.replace("impl CallerRegistry {", "impl Renderer {"),
            format!("mod renderer {{\n{source}\n}}"),
            format!("/* {source} */"),
            format!("const HIDDEN: &str = r###\"{source}\"###;"),
            source.replace(
                "model: &crate::semantics_objects::ObjectSemantics,",
                "callback: fn(model: &crate::semantics_objects::ObjectSemantics,),",
            ),
            format!("{source}\nfn  deliver_joint_seal () {{}}"),
        ] {
            assert!(model_marker(INPUT, &changed).is_some());
        }
    }

    #[test]
    fn algorithm_failure_borrow_requires_the_real_test_only_helper() {
        const NAME: &str = "deliver_joint_algorithm_failure_for_test";
        const HEADER: &str =
            "#[cfg(test)]\n    pub(crate) fn deliver_joint_algorithm_failure_for_test(";
        let source = input();
        assert_eq!(source.matches(HEADER).count(), 1);
        assert_eq!(model_marker(INPUT, &source), None);

        for changed in [
            source.replace(HEADER, "pub(crate) fn deliver_joint_algorithm_failure_for_test("),
            source.replace("#[cfg(test)]\n    pub(crate) fn deliver_joint_algorithm", "#[cfg(not(test))]\n    pub(crate) fn deliver_joint_algorithm"),
            source.replace(HEADER, "/* #[cfg(test)] */\n    pub(crate) fn deliver_joint_algorithm_failure_for_test("),
            source.replace(HEADER, "#[doc = \"#[cfg(test)]\"]\n    pub(crate) fn deliver_joint_algorithm_failure_for_test("),
            source.replace(NAME, "other_algorithm_failure"),
            source.replace("impl CallerRegistry {", "impl Renderer {"),
            format!("{source}\nimpl CallerRegistry {{\n    #[cfg(test)]\n    fn {NAME}() {{}}\n}}"),
        ] {
            assert!(model_marker(INPUT, &changed).is_some());
        }

        let (signature, body) = function(&source, NAME, Some("impl CallerRegistry {")).unwrap();
        for parameter in [
            "model: crate::semantics_objects::ObjectSemantics,",
            "model: &mut crate::semantics_objects::ObjectSemantics,",
            "callback: fn(model: &crate::semantics_objects::ObjectSemantics,),",
        ] {
            let mut changed = source.clone();
            changed.replace_range(
                signature.clone(),
                &source[signature.clone()].replace(MODEL_PARAMETER, parameter),
            );
            assert!(model_marker(INPUT, &changed).is_some());
        }
        for declaration in [
            "let _owned = crate::semantics_objects::ObjectSemantics::new();",
            "let _owned: crate::semantics_objects::ObjectSemantics;",
        ] {
            let mut changed = source.clone();
            changed.insert_str(body.start, declaration);
            assert!(model_marker(INPUT, &changed).is_some());
        }
        let mut changed = source.clone();
        changed.replace_range(
            signature.end + 1..body.start - 1,
            " -> &crate::semantics_objects::ObjectSemantics ",
        );
        assert!(model_marker(INPUT, &changed).is_some());
    }

    #[test]
    fn test_only_helper_cannot_be_input_to_an_attribute_stripping_macro() {
        let source = input();
        let header = "#[cfg(test)]\n    pub(crate) fn deliver_joint_algorithm_failure_for_test(";
        let begin = source.find(header).unwrap();
        let (_, body) = function(
            &source,
            "deliver_joint_algorithm_failure_for_test",
            Some("impl CallerRegistry {"),
        )
        .unwrap();
        let item = &source[begin..body.end + 1];
        let rejected: Vec<_> = [('(', ')'), ('[', ']')]
            .into_iter()
            .map(|(open, close)| {
                let mut changed = source.clone();
                changed.replace_range(
                    begin..body.end + 1,
                    &format!("strip_test_gate!{open}\n    {item}\n    {close};"),
                );
                model_marker(INPUT, &changed).is_some()
            })
            .collect();
        assert_eq!(rejected, [true, true]);
    }

    #[test]
    fn algorithm_seal_borrow_requires_the_real_test_only_helper() {
        const NAME: &str = "deliver_joint_algorithm_seal_for_test";
        const HEADER: &str =
            "#[cfg(test)]\n    pub(crate) fn deliver_joint_algorithm_seal_for_test(";
        let source = input();
        assert_eq!(source.matches(HEADER).count(), 1);
        assert_eq!(model_marker(INPUT, &source), None);

        for changed in [
            source.replace(HEADER, "pub(crate) fn deliver_joint_algorithm_seal_for_test("),
            source.replace(HEADER, "#[cfg(not(test))]\n    pub(crate) fn deliver_joint_algorithm_seal_for_test("),
            source.replace(HEADER, "/* #[cfg(test)] */\n    pub(crate) fn deliver_joint_algorithm_seal_for_test("),
            source.replace(HEADER, "#[doc = \"#[cfg(test)]\"]\n    pub(crate) fn deliver_joint_algorithm_seal_for_test("),
            source.replace(NAME, "other_algorithm_seal"),
            source.replace("impl CallerRegistry {", "impl Renderer {"),
            format!("{source}\nimpl CallerRegistry {{\n    #[cfg(test)]\n    fn {NAME}() {{}}\n}}"),
        ] {
            assert!(model_marker(INPUT, &changed).is_some());
        }

        let (signature, body) = function(&source, NAME, Some("impl CallerRegistry {")).unwrap();
        for parameter in [
            "model: crate::semantics_objects::ObjectSemantics,",
            "model: &mut crate::semantics_objects::ObjectSemantics,",
            "callback: fn(model: &crate::semantics_objects::ObjectSemantics,),",
        ] {
            let mut changed = source.clone();
            changed.replace_range(
                signature.clone(),
                &source[signature.clone()].replace(MODEL_PARAMETER, parameter),
            );
            assert!(model_marker(INPUT, &changed).is_some());
        }
        for declaration in [
            "let _owned = crate::semantics_objects::ObjectSemantics::new();",
            "let _owned: crate::semantics_objects::ObjectSemantics;",
        ] {
            let mut changed = source.clone();
            changed.insert_str(body.start, declaration);
            assert!(model_marker(INPUT, &changed).is_some());
        }
        let mut changed = source.clone();
        changed.replace_range(
            signature.end + 1..body.start - 1,
            " -> &crate::semantics_objects::ObjectSemantics ",
        );
        assert!(model_marker(INPUT, &changed).is_some());
    }

    #[test]
    fn algorithm_seal_helper_cannot_be_input_to_an_attribute_stripping_macro() {
        let source = input();
        let header = "#[cfg(test)]\n    pub(crate) fn deliver_joint_algorithm_seal_for_test(";
        let begin = source.find(header).unwrap();
        let (_, body) = function(
            &source,
            "deliver_joint_algorithm_seal_for_test",
            Some("impl CallerRegistry {"),
        )
        .unwrap();
        let item = &source[begin..body.end + 1];
        let rejected: Vec<_> = [('(', ')'), ('[', ']'), ('{', '}')]
            .into_iter()
            .map(|(open, close)| {
                let mut changed = source.clone();
                changed.replace_range(
                    begin..body.end + 1,
                    &format!("strip_test_gate!{open}\n    {item}\n    {close};"),
                );
                model_marker(INPUT, &changed).is_some()
            })
            .collect();
        assert_eq!(rejected, [true, true, true]);
    }

    #[test]
    fn counts_and_same_consumer_drain_keep_their_existing_exemptions() {
        for source in [
            "let rounds = outcome.continuity_rounds;",
            "if engine.continuity_deferred {}",
            "let cuts = report.continuity_cuts;",
            "let events = poll_records_to_position();",
        ] {
            assert!(!uses_private_record_fields(
                "src/render.rs",
                source,
                NO_FACADE
            ));
        }
        assert_eq!(model_marker(INPUT, "fn route() { deliver(tail); }"), None);
    }

    /// The test oracles still pin the production shape-to-home
    /// authorization: literal drift on either side fails here.
    #[test]
    fn shape_home_pins_match_production() {
        assert_eq!(JOURNAL, super::JOURNAL);
        assert_eq!(CORROBORATION_HOME, super::CORROBORATION_HOME);
        assert_eq!(FIXTURE_HOME, super::JOURNAL_TESTS);
        assert_eq!(TESTS_DECLARATION, super::TESTS_CHILD_DECLARATION);
        assert_eq!(GUARDS, CORROBORATION);
        assert_eq!(FIXTURE_INITIALIZERS, PRODUCER_INITIALIZERS);
        assert_eq!(JOURNAL_MODULE_FILES.len(), 21);
        assert_eq!(JOURNAL_MODULE_FILES[0], JOURNAL);
        for member in NON_USERSPACE_MEMBERS {
            assert!(
                JOURNAL_MODULE_FILES.contains(&member),
                "{member} stays a golden member"
            );
        }
        for home in [CORROBORATION_HOME, FIXTURE_HOME] {
            assert!(
                JOURNAL_MODULE_FILES.contains(&home),
                "{home} is a canonical member"
            );
        }
    }

    fn canonical_list() -> Vec<String> {
        JOURNAL_MODULE_FILES
            .iter()
            .map(|file| file.to_string())
            .collect()
    }

    /// Repo-relative `.rs` files anywhere under the journal module
    /// directory (recursive): the disk leg of the closure self-check.
    /// A sibling file joins the module only through a facade
    /// declaration, which the declaration leg pins.
    fn disk_module_files(root: &std::path::Path) -> Vec<String> {
        let mut out = Vec::new();
        let mut stack = vec![root.join("src/semantics_objects/journal")];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).expect("read module dir") {
                let path = entry.expect("dir entry").path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                if path.extension().is_some_and(|extension| extension == "rs") {
                    out.push(
                        path.strip_prefix(root)
                            .expect("root prefix")
                            .to_string_lossy()
                            .into_owned(),
                    );
                }
            }
        }
        out
    }

    /// The existence leg as a predicate: the first canonical member
    /// missing from disk, if any. The kill test below removes one
    /// member from a faithful copy and asserts this names it.
    fn existence_leg_missing(root: &std::path::Path) -> Option<String> {
        canonical_list()
            .into_iter()
            .find(|file| !root.join(file).is_file())
    }

    /// The disk leg as a predicate, so the kill test below exercises
    /// the same comparison that guards the real tree.
    fn disk_leg_matches(root: &std::path::Path) -> bool {
        let mut on_disk = disk_module_files(root);
        on_disk.sort();
        let mut listed: Vec<String> = canonical_list()
            .into_iter()
            .filter(|file| file.starts_with("src/semantics_objects/journal/"))
            .collect();
        listed.sort();
        on_disk == listed
    }

    /// Three-way self-check: the mod-driven declaration enumeration
    /// equals the canonical list equals the files on disk. Any drift
    /// fails here instead of silently changing gate coverage.
    #[test]
    fn canonical_journal_closure_matches_declarations_and_disk() {
        let root = std::path::Path::new(".");
        let canonical = canonical_list();
        // Declaration leg: every facade `mod` resolves to exactly the
        // canonical file, in canonical order.
        let enumerated = split_sources::module_closure_files_at(root, JOURNAL)
            .expect("facade declarations resolve");
        assert_eq!(enumerated, canonical);
        // Disk leg: every file under the module directory is listed.
        assert!(disk_leg_matches(root));
        // Existence leg: every listed file is on disk.
        assert_eq!(existence_leg_missing(root), None);
        // Header compatibility: the old header-driven reader sees a
        // strict subset (facade, split children, fixture child) —
        // never more than the canonical list, never a different set.
        let header_files =
            split_sources::validate_child_graph(JOURNAL).expect("header graph validates");
        let header_set: std::collections::HashSet<&str> =
            header_files.iter().map(String::as_str).collect();
        let expected_header: std::collections::HashSet<&str> = [
            JOURNAL,
            "src/semantics_objects/journal/adapter.rs",
            "src/semantics_objects/journal/audit.rs",
            "src/semantics_objects/journal/births.rs",
            "src/semantics_objects/journal/ingest.rs",
            "src/semantics_objects/journal/seal.rs",
            "src/semantics_objects/journal/settle.rs",
            "src/semantics_objects/journal/taint.rs",
            FIXTURE_HOME,
        ]
        .into_iter()
        .collect();
        assert_eq!(header_set, expected_header);
        for file in &header_files {
            assert!(canonical.contains(file), "{file} is canonical");
        }
        // Descendant inclusion: both existing file-backed
        // descendants are closure members — the `#[path]`-loaded
        // test-only grandchild behind `joint_driver` and the
        // cross-crate descendant behind `root_proof_tests`.
        // The declaration leg above already proves the reader
        // resolves them; these asserts pin the intent.
        for descendant in [
            "src/semantics_objects/tests/raw_disposition_tests.rs",
            "crates/ebpf/src/journal_roots.rs",
        ] {
            assert!(
                canonical.contains(&descendant.to_string()),
                "{descendant} is a closure member"
            );
            assert!(root.join(descendant).is_file(), "{descendant} still exists");
        }
    }

    /// Mechanical redaction: blank every occurrence of each token
    /// substring the predicate scans for. The baseline this produces
    /// must read clean (asserted per file below), which pins the
    /// redactor complete against the predicate's exact token set;
    /// structure (`fn` items, braces) is untouched.
    fn redact_private_tokens(text: &str) -> String {
        let mut redacted = text.to_string();
        for token in [
            "entry_ip",
            "entry_stamp",
            "return_stamp",
            "poll_records",
            "decode_record",
            ".continuity",
        ] {
            redacted = redacted.replace(token, &" ".repeat(token.len()));
        }
        redacted
    }

    /// The redactor blanks every token the predicate scans for —
    /// including tokens no golden file contains today
    /// (`poll_records`, `decode_record`), which the per-file
    /// restore asserts cannot pin. Dropping any token from the
    /// redactor list fails here. Structure is untouched.
    #[test]
    fn redactor_blanks_every_scanned_token() {
        let probe = "entry_ip entry_stamp return_stamp poll_records decode_record .continuity";
        let redacted = redact_private_tokens(probe);
        for token in [
            "entry_ip",
            "entry_stamp",
            "return_stamp",
            "poll_records",
            "decode_record",
            ".continuity",
        ] {
            assert!(!redacted.contains(token), "{token} is blanked");
        }
        assert_eq!(redacted.len(), probe.len());
    }

    /// Plants for the predicate, non-vacuous per file: each golden
    /// member is mechanically redacted to a baseline the predicate
    /// must read clean (restore/green, asserted — this pins the
    /// redactor complete), then the forbidden leak and an
    /// exact-shape duplicate each must trip (plant/red). A new
    /// unlisted child gets the full gate under any facade. Each row
    /// prints for the report matrix (visible with --nocapture).
    #[test]
    fn forbidden_plants_trip_in_every_canonical_file_and_new_children() {
        let facade = journal();
        let leak = "fn leak() { render(record.entry_ip); }";
        for file in JOURNAL_MODULE_FILES {
            let text = std::fs::read_to_string(file).expect("read real module file");
            let baseline = redact_private_tokens(&text);
            assert!(
                !uses_private_record_fields(file, &baseline, &facade),
                "{file} redacted baseline reads clean"
            );
            assert!(
                uses_private_record_fields(file, &format!("{baseline}\n{leak}\n"), &facade),
                "{file} plant trips"
            );
            // An exact-shape duplicate trips too, even in a home file:
            // the redacted home holds no shape, and the appended copy
            // sits outside the exempted position.
            assert!(
                uses_private_record_fields(file, &format!("{baseline}\n{GUARDS}\n"), &facade),
                "{file} guard duplicate trips"
            );
            println!("PLANT-MATRIX file={file} restore=green leak=red guards=red");
        }
        // A new unlisted child gets the full gate under any facade.
        for plant in [leak, GUARDS, FIXTURE_INITIALIZERS] {
            for path in [
                "src/semantics_objects/journal/unlisted_child.rs",
                "src/semantics_objects/journal/deep/nested.rs",
            ] {
                assert!(
                    uses_private_record_fields(path, plant, &facade),
                    "{path} plant trips"
                );
                assert!(
                    uses_private_record_fields(path, plant, NO_FACADE),
                    "{path} plant trips without facade"
                );
            }
        }
    }

    /// The declaration-derived reader sees every golden file: a
    /// planted needle in any canonical member is visible through
    /// `read_enumerated_at`. The self-check legs kill drift: an
    /// unlisted file trips the disk leg, a new declared child or
    /// grandchild trips the declaration leg, and an unresolvable
    /// `#[path]` errors typed.
    #[test]
    fn module_reader_covers_every_canonical_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let mut originals = Vec::new();
        for file in JOURNAL_MODULE_FILES {
            let text = std::fs::read_to_string(file).expect("read real module file");
            let dest = root.join(file);
            std::fs::create_dir_all(dest.parent().expect("parent")).expect("mkdir");
            std::fs::write(&dest, &text).expect("write");
            originals.push((file, text));
        }
        // Controls: the faithful copy matches both legs.
        assert!(disk_leg_matches(root));
        let enumerated = split_sources::module_closure_files_at(root, JOURNAL)
            .expect("fake declarations resolve");
        assert_eq!(enumerated, canonical_list());
        let needle = ["SemanticCallerBinding", "scripted"].join("::");
        for (file, text) in &originals {
            let dest = root.join(file);
            std::fs::write(&dest, format!("{text}\n// {needle}\n")).expect("plant");
            let seen = split_sources::read_enumerated_at(root, JOURNAL);
            assert!(seen.contains(&needle), "{file} plant is visible");
            std::fs::write(&dest, text).expect("restore");
        }
        // Declaration leg: a new declared child is not the canonical set.
        let facade_path = root.join(JOURNAL);
        let facade = std::fs::read_to_string(&facade_path).expect("read fake facade");
        std::fs::write(&facade_path, format!("{facade}\nmod evil;\n")).expect("write");
        std::fs::write(
            root.join("src/semantics_objects/journal/evil.rs"),
            "fn evil() {}\n",
        )
        .expect("write");
        let enumerated = split_sources::module_closure_files_at(root, JOURNAL)
            .expect("fake declarations resolve");
        assert_eq!(enumerated.len(), canonical_list().len() + 1);
        assert_ne!(enumerated, canonical_list());
        // Disk leg: an unlisted file is not the canonical set either.
        std::fs::write(&facade_path, &facade).expect("restore");
        std::fs::remove_file(root.join("src/semantics_objects/journal/evil.rs")).expect("remove");
        std::fs::write(
            root.join("src/semantics_objects/journal/evil2.rs"),
            "fn evil() {}\n",
        )
        .expect("write");
        assert!(!disk_leg_matches(root));
        // Transitive leg: a new grandchild behind a child
        // declaration is not the canonical set either.
        std::fs::remove_file(root.join("src/semantics_objects/journal/evil2.rs")).expect("remove");
        let driver_path = root.join("src/semantics_objects/joint_driver.rs");
        let driver = std::fs::read_to_string(&driver_path).expect("read fake child");
        std::fs::write(
            &driver_path,
            format!("{driver}\n#[path = \"tests/evil3.rs\"]\nmod evil3;\n"),
        )
        .expect("write");
        std::fs::write(
            root.join("src/semantics_objects/tests/evil3.rs"),
            "fn evil() {}\n",
        )
        .expect("write");
        let enumerated = split_sources::module_closure_files_at(root, JOURNAL)
            .expect("fake declarations resolve");
        assert_eq!(enumerated.len(), canonical_list().len() + 1);
        assert_ne!(enumerated, canonical_list());
        // Unresolvable `#[path]`: the reader errors typed instead of
        // silently dropping the edge.
        std::fs::write(
            &driver_path,
            format!("{driver}\n#[path = \"tests/nowhere.rs\"]\nmod evil4;\n"),
        )
        .expect("write");
        assert!(split_sources::module_closure_files_at(root, JOURNAL).is_err());
    }

    /// The existence leg fires: a faithful copy passes, and removing
    /// the collected-origin child outside the journal directory names exactly that file.
    #[test]
    fn existence_leg_fires_on_a_missing_member() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        for file in JOURNAL_MODULE_FILES {
            let text = std::fs::read_to_string(file).expect("read real module file");
            let dest = root.join(file);
            std::fs::create_dir_all(dest.parent().expect("parent")).expect("mkdir");
            std::fs::write(&dest, &text).expect("write");
        }
        assert_eq!(existence_leg_missing(root), None);
        let removed = "src/semantics_objects/joint_driver/collected_call_origin.rs";
        std::fs::remove_file(root.join(removed)).expect("remove");
        assert_eq!(existence_leg_missing(root), Some(removed.to_string()));
    }

    /// Fail-closed matrix: every pathological module shape the
    /// recursive reader refuses — cycles, an over-deep chain, an
    /// ambiguous child, missing children, an unparseable facade, and
    /// the exotic forms (`#[cfg_attr]`, `#[path]` on an inline
    /// module, file-backed modules inside inline modules). Each case
    /// plants one shape in a scratch tree and asserts the exact
    /// refusal: a typed error code or a panic naming the site.
    #[test]
    fn module_closure_refuses_pathological_shapes() {
        enum Refusal {
            Panic(&'static str),
            Error(&'static str),
        }
        fn files_for(shape: &str) -> Vec<(String, String)> {
            const FACADE: &str = "facade.rs";
            match shape {
                "cycle" => vec![
                    (
                        FACADE.to_string(),
                        "#[path = \"a.rs\"]\nmod a;\n".to_string(),
                    ),
                    (
                        "a.rs".to_string(),
                        "#[path = \"facade.rs\"]\nmod back;\n".to_string(),
                    ),
                ],
                "self-cycle" => vec![(
                    FACADE.to_string(),
                    "#[path = \"facade.rs\"]\nmod myself;\n".to_string(),
                )],
                "depth" => {
                    let mut files = vec![(FACADE.to_string(), "mod c00;\n".to_string())];
                    let mut dir = "facade".to_string();
                    for depth in 0..34 {
                        files.push((
                            format!("{dir}/c{depth:02}.rs"),
                            format!("mod c{:02};\n", depth + 1),
                        ));
                        dir = format!("{dir}/c{depth:02}");
                    }
                    files
                }
                "cfg_attr" => vec![(
                    FACADE.to_string(),
                    "#[cfg_attr(test, path = \"x.rs\")]\nmod evil;\n".to_string(),
                )],
                "path-on-inline" => vec![(
                    FACADE.to_string(),
                    "#[path = \"x.rs\"]\nmod inl {}\n".to_string(),
                )],
                "nested-in-inline" => {
                    vec![(
                        FACADE.to_string(),
                        "mod outer {\nmod inner;\n}\n".to_string(),
                    )]
                }
                "ambiguous" => vec![
                    (FACADE.to_string(), "mod amb;\n".to_string()),
                    ("facade/amb.rs".to_string(), "fn amb() {}\n".to_string()),
                    ("facade/amb/mod.rs".to_string(), "fn amb() {}\n".to_string()),
                ],
                "missing-child" => vec![(FACADE.to_string(), "mod missing;\n".to_string())],
                "missing-path" => vec![(
                    FACADE.to_string(),
                    "#[path = \"nowhere.rs\"]\nmod evil;\n".to_string(),
                )],
                "missing-facade" => Vec::new(),
                "unparseable" => vec![(FACADE.to_string(), "fn broken( {\n".to_string())],
                unknown => panic!("unknown refusal shape {unknown}"),
            }
        }
        for (shape, refusal) in [
            ("cycle", Refusal::Panic("cycle re-enters")),
            ("self-cycle", Refusal::Panic("cycle re-enters")),
            ("depth", Refusal::Panic("deeper than")),
            ("cfg_attr", Refusal::Panic("#[cfg_attr]")),
            ("path-on-inline", Refusal::Panic("#[path] on inline")),
            (
                "nested-in-inline",
                Refusal::Panic("nested in an inline module"),
            ),
            ("ambiguous", Refusal::Panic("ambiguous")),
            ("missing-child", Refusal::Error("missing_child")),
            ("missing-path", Refusal::Error("unresolvable_path")),
            ("missing-facade", Refusal::Error("missing_file")),
            ("unparseable", Refusal::Panic("cannot parse")),
        ] {
            let dir = tempfile::tempdir().expect("tempdir");
            let root = dir.path();
            for (path, content) in files_for(shape) {
                let dest = root.join(path);
                if let Some(parent) = dest.parent() {
                    std::fs::create_dir_all(parent).expect("mkdir");
                }
                std::fs::write(&dest, content).expect("write");
            }
            match refusal {
                Refusal::Error(code) => {
                    let err = split_sources::module_closure_members_at(root, "facade.rs")
                        .err()
                        .unwrap_or_else(|| panic!("{shape} refuses typed"));
                    assert_eq!(err.code(), code, "{shape} refusal kind");
                }
                Refusal::Panic(needle) => {
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        let _ = split_sources::module_closure_members_at(root, "facade.rs");
                    }));
                    let message = match result {
                        Ok(_) => panic!("{shape} refuses"),
                        Err(payload) => payload
                            .downcast_ref::<String>()
                            .cloned()
                            .or_else(|| payload.downcast_ref::<&str>().map(|text| text.to_string()))
                            .unwrap_or_default(),
                    };
                    assert!(
                        message.contains(needle),
                        "{shape} names its site: {message}"
                    );
                }
            }
            println!("REFUSAL-MATRIX shape={shape} refused");
        }
    }
}
