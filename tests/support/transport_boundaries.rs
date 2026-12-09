//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Source sentinels shared with a standalone, dependency-free regression seam.

// One declaration per test binary (at the crate root): including the
// helper here as well trips clippy::duplicate_mod.
use super::split_sources;

const JOURNAL: &str = "src/semantics_objects/journal.rs";
const JOURNAL_TESTS: &str = "src/semantics_objects/journal/tests.rs";
const INPUT: &str = "src/discovery/caller_registry/instance_input.rs";
const CORROBORATION: &str = "    if base.continuity.entry_ip != begin.entry_ip() {\n        return false;\n    }\n    if !stamp_agrees(&base.continuity.entry_stamp, &begin.entry_stamp()) {\n        return false;\n    }";
const MODEL_PARAMETER: &str = "model: &crate::semantics_objects::ObjectSemantics,";
const PRODUCER_TEST_MODULE: &str = "#[cfg(test)]\npub(crate) mod tests {";
const PRODUCER_INITIALIZERS: &str = "    base.continuity.entry_ip = ENTRY_IP;\n    base.continuity.entry_stamp = InstanceStamp {\n        epoch: 7,\n        global: 8,\n        fault: 9,\n        file_slot_plus1: 3,\n        flags: STAMP_VALID,\n    };\n    base.continuity.return_stamp = base.continuity.entry_stamp;";
pub const NATIVE_PRODUCER_TEST_CHILD: &str =
    "src/semantics_objects/journal/native_producer_tests.rs";
const NATIVE_PRODUCER_MODULE: &str = "#[cfg(test)]\nmod native_producer_tests;";
const NATIVE_PRODUCER_NAME: &str = "native_producer_tests";
pub const ROOT_PROOF_TEST_CHILD: &str = "src/semantics_objects/journal/root_proof_tests.rs";
const ROOT_PROOF_MODULE: &str = "#[cfg(all(test, p11scope_journal_roots))]\nmod root_proof_tests;";
const ROOT_PROOF_NAME: &str = "root_proof_tests";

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

/// Applied to every src file, including the parent and the private child.
pub fn native_producer_test_child_references_are_canonical(path: &str, source: &str) -> bool {
    if path == JOURNAL {
        native_producer_test_child_is_isolated(source)
    } else {
        !source.contains(NATIVE_PRODUCER_NAME)
    }
}

/// Split candidacy: the journal module's exact-shape exemptions cover
/// the facade and every split child, never other files.
fn journal_module_path(path: &str) -> bool {
    path == JOURNAL || path.starts_with("src/semantics_objects/journal/")
}

pub fn uses_private_record_fields(path: &str, source: &str) -> bool {
    let mut scan = source.as_bytes().to_vec();
    if journal_module_path(path)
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
    if journal_module_path(path) {
        let initializers = if path == JOURNAL_TESTS {
            producer_fixture_initializers_in_test_file(source)
        } else {
            producer_fixture_initializers(source)
        };
        if let Some(initializers) = initializers {
            scan[initializers].fill(b' ');
        }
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

fn producer_fixture_initializers(source: &str) -> Option<Span> {
    let code = code_only(source);
    let mut headers = source
        .match_indices(PRODUCER_TEST_MODULE)
        .filter(|(start, _)| {
            code[*start..*start + PRODUCER_TEST_MODULE.len()] == *PRODUCER_TEST_MODULE.as_bytes()
        });
    let (module_start, _) = headers.next()?;
    if headers.next().is_some()
        || !balanced(&code[..module_start], b'{', b'}')
        || !balanced(&code[..module_start], b'(', b')')
        || !balanced(&code[..module_start], b'[', b']')
    {
        return None;
    }
    let module_open = module_start + PRODUCER_TEST_MODULE.len() - 1;
    let module_close = closing(&code, module_open, b'{', b'}')?;
    let (signature, body) = function(
        source,
        "producer_agreement_pair",
        Some("pub(crate) mod tests {"),
    )?;
    if body.start <= module_open || body.end >= module_close {
        return None;
    }
    fixture_initializers_span(source, &code, signature, body)
}

/// Split shape: the test module moved out whole, so the source IS the
/// test module file and the fixture sits at its top level. Same exact
/// checks as the wrapped shape; only the ancestry differs.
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
    const TEST_MODULE: &str = "#[cfg(test)]\npub(crate) mod tests {";

    fn journal() -> String {
        std::fs::read_to_string(JOURNAL).expect("read real journal")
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
        assert!(uses_private_record_fields(ROOT_PROOF_TEST_CHILD, &child));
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
            &child
        ));
        assert!(native_producer_test_child_references_are_canonical(
            NATIVE_PRODUCER_TEST_CHILD,
            &child
        ));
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
                uses_private_record_fields(path, "record.entry_ip"),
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

    fn producer_fixture_item() -> String {
        let source = split_sources::read(JOURNAL).to_owned();
        let start = source.find("fn producer_agreement_pair(").unwrap();
        let end = start + source[start..].find("\nfn producer_pair_agrees(").unwrap();
        source[start..end].to_owned()
    }

    fn producer_fixture() -> String {
        format!("{TEST_MODULE}\n{}\n}}", producer_fixture_item())
    }

    #[test]
    fn real_journal_failure_is_isolated_to_the_producer_fixture_initializers() {
        let source = split_sources::read(JOURNAL).to_owned();
        assert_eq!(source.matches(FIXTURE_INITIALIZERS).count(), 1);
        assert!(!uses_private_record_fields(
            JOURNAL,
            &source.replace(FIXTURE_INITIALIZERS, "")
        ));
    }

    #[test]
    fn exact_real_producer_fixture_is_permitted_in_its_test_module() {
        assert!(!uses_private_record_fields(JOURNAL, &producer_fixture()));
    }

    #[test]
    fn producer_fixture_requires_unique_direct_test_ancestry() {
        let source = producer_fixture();
        let item = producer_fixture_item();
        for path in [
            "src/render.rs",
            "src/output.rs",
            "src/semantics_objects/other.rs",
        ] {
            assert!(uses_private_record_fields(path, &source), "{path}");
        }
        for (case, changed) in [
            ("missing gate", source.replace("#[cfg(test)]\n", "")),
            (
                "production gate",
                source.replace("#[cfg(test)]", "#[cfg(not(test))]"),
            ),
            (
                "comment gate",
                source.replace("#[cfg(test)]", "/* #[cfg(test)] */"),
            ),
            (
                "literal gate",
                source.replace("#[cfg(test)]", "#[doc = \"#[cfg(test)]\"]"),
            ),
            (
                "renamed module",
                source.replace("mod tests {", "mod production {"),
            ),
            (
                "renamed helper",
                source.replace("fn producer_agreement_pair(", "fn other_fixture("),
            ),
            (
                "different fixture return",
                source.replace("-> ([u8; 224], [u8; 632])", "-> ([u8; 225], [u8; 632])"),
            ),
            ("production helper", item.clone()),
            (
                "decoy test gate beside production owner",
                format!(
                    "{TEST_MODULE}\n}}\n{}",
                    source.replace("#[cfg(test)]", "#[cfg(not(test))]")
                ),
            ),
            ("nested module", format!("mod production {{\n{source}\n}}")),
            (
                "nested fake gate",
                format!("fn production() {{\n{source}\n}}"),
            ),
            ("comment source", format!("/* {source} */")),
            (
                "raw literal source",
                format!("const HIDDEN: &str = r####\"{source}\"####;"),
            ),
            (
                "duplicate helper",
                source.replace(
                    TEST_MODULE,
                    &format!("{TEST_MODULE}\nfn producer_agreement_pair() {{}}"),
                ),
            ),
        ] {
            assert!(uses_private_record_fields(JOURNAL, &changed), "{case}");
        }
        for (open, close) in [('(', ')'), ('[', ']'), ('{', '}')] {
            let module_input = format!("strip_test_gate!{open}\n{source}\n{close};");
            assert!(
                uses_private_record_fields(JOURNAL, &module_input),
                "module macro {open}"
            );
            let helper_input = format!("{TEST_MODULE}\nstrip_helper!{open}\n{item}\n{close};\n}}");
            assert!(
                uses_private_record_fields(JOURNAL, &helper_input),
                "helper macro {open}"
            );
        }
    }

    #[test]
    fn producer_fixture_exception_cannot_authorize_other_or_nested_private_uses() {
        let source = producer_fixture();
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
            assert!(uses_private_record_fields(JOURNAL, &changed), "{case}");
        }
        for (open, close) in [('(', ')'), ('[', ']'), ('{', '}')] {
            let replacement =
                format!("        initializer!{open}\n{FIXTURE_INITIALIZERS}\n{close};");
            let changed = source.replace(FIXTURE_INITIALIZERS, &replacement);
            assert!(
                uses_private_record_fields(JOURNAL, &changed),
                "initializer macro {open}"
            );
        }
        for added in [
            "fn render(record: Record) { render(record.entry_ip); }",
            "fn other(record: Record) { let raw = record.continuity; }",
        ] {
            assert!(uses_private_record_fields(
                JOURNAL,
                &format!("{source}\n{added}")
            ));
        }
    }

    /// The split-out test module file authorizes only its exact
    /// fixture shape: a unique top-level helper with the known
    /// return and the unique direct initializers.
    #[test]
    fn test_file_fixture_exception_rejects_broken_shapes() {
        let real = std::fs::read_to_string(JOURNAL_TESTS).expect("read journal tests");
        assert!(
            !uses_private_record_fields(JOURNAL_TESTS, &real),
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
                uses_private_record_fields(JOURNAL_TESTS, &changed),
                "{case}"
            );
        }
        assert!(uses_private_record_fields(
            "src/semantics_objects/other.rs",
            &real
        ));
    }

    #[test]
    fn function_locator_handles_the_actual_array_return_without_accepting_declarations() {
        let source = producer_fixture();
        let (_, body) = function(
            &source,
            "producer_agreement_pair",
            Some("pub(crate) mod tests {"),
        )
        .expect("the real array-return helper has a body");
        assert!(source[body].contains(FIXTURE_INITIALIZERS));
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

    #[test]
    fn real_journal_has_only_internal_corroboration_reads() {
        assert!(!uses_private_record_fields(JOURNAL, &journal()));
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
        let source = split_sources::read(JOURNAL).to_owned();
        for path in [
            "src/render.rs",
            "src/output.rs",
            "src/semantics_objects/other.rs",
        ] {
            assert!(uses_private_record_fields(path, &source), "{path}");
        }
        for changed in [
            source.replace("fn end_agrees_with_begin(", "fn other_consumer("),
            source.replace(
                GUARDS,
                &format!("{GUARDS}\n    render(base.continuity.entry_ip);"),
            ),
            source.replace(
                "return false;\n    }\n    if !stamp_agrees",
                "return true;\n    }\n    if !stamp_agrees",
            ),
            source.replace("entry_ip != begin", "entry_ip == begin"),
            format!("{source}\nfn leak() {{ render(record.entry_stamp); }}"),
            format!("{source}\nfn leak() {{ render(record.return_stamp); }}"),
            format!("{source}\nfn leak() {{ render(record.continuity); }}"),
            format!("{source}\nfn leak() {{ let _ = decode_record(bytes); }}"),
            format!("{source}\nfn end_agrees_with_begin() {{}}"),
        ] {
            assert!(uses_private_record_fields(JOURNAL, &changed));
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
        let source = split_sources::read(JOURNAL).to_owned();
        assert_eq!(source.matches(CORROBORATION).count(), 1);
        for changed in [
            source.replace(GUARDS, &format!("{GUARDS}\n{GUARDS}")),
            source.replace(GUARDS, &format!("    if false {{\n{GUARDS}\n    }}")),
            format!("fn wrapper() {{\n{source}\n}}"),
            format!("/* {source} */"),
            format!("const HIDDEN: &str = r###\"{source}\"###;"),
            format!("{source}\nfn  end_agrees_with_begin () {{}}"),
        ] {
            assert!(uses_private_record_fields(JOURNAL, &changed));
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
            assert!(!uses_private_record_fields("src/render.rs", source));
        }
        assert_eq!(model_marker(INPUT, "fn route() { deliver(tail); }"), None);
    }
}
