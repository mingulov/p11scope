
#[test]
fn enclosing_fn_crosses_long_signatures_and_closures() {
    let text = "\
fn spawn_on(\n\
    a: usize,\n\
    b: usize,\n\
    c: usize,\n\
    d: usize,\n\
    e: usize,\n\
    f: usize,\n\
) -> Self {\n\
    let run = |x: usize| {\n\
        thing.env_clear();\n\
    };\n\
}\n";
    let blanked = blank_non_code(text);
    let lines: Vec<&str> = blanked.lines().collect();
    assert_eq!(enclosing_fn(&lines, 10).as_deref(), Some("spawn_on"));
}

/// Chain facts for a blanked fixture whose scrub site is line 1.
fn chain_facts_for(lines: &[&str]) -> ChainFacts {
    let blanked: Vec<String> = lines.iter().map(|line| blank_non_code(line)).collect();
    let comments: Vec<String> = lines.iter().map(|line| blank_comments(line)).collect();
    let blank_refs: Vec<&str> = blanked.iter().map(String::as_str).collect();
    let comment_refs: Vec<&str> = comments.iter().map(String::as_str).collect();
    chain_facts(&blank_refs, &comment_refs, 1)
}

#[test]
fn chain_facts_reads_flag_strings_through_comments() {
    // A flags re-add on a string-bearing line counts, comments don't hide
    // it, and the terminator still resolves on the blanked side.
    let facts = chain_facts_for(&[
        "        .env_clear()",
        "        .env(\"RUSTFLAGS\", \"--cfg x\") // keep",
        "        .output()",
    ]);
    assert!(facts.adds_coverage_flags);
    assert!(facts.has_terminator);
    // The encoded spelling counts too.
    let facts = chain_facts_for(&[
        "        .env_clear()",
        "        .env(\"CARGO_ENCODED_RUSTFLAGS\", \"-C x\")",
        "        .spawn()",
    ]);
    assert!(facts.adds_coverage_flags);
    // A clean chain stays clean even next to a comment that names flags.
    let facts = chain_facts_for(&[
        "        .env_clear()",
        "        // never .env(\"RUSTFLAGS\", _) here",
        "        .env(\"PATH\", \"x\")",
        "        .output()",
    ]);
    assert!(!facts.adds_coverage_flags);
    assert!(facts.has_terminator);
}

#[test]
fn forbid_needle_matches_calls_not_prose() {
    // Fixtures spelled in fragments: the forbid scan reads this file too.
    let call = ["    cmd.env_rem", "ove(\"LLVM_PROFILE_FILE\");\n"].concat();
    let spaced = ["    cmd.env_rem", "ove( \"LLVM_PROFILE_FILE\" );\n"].concat();
    assert!(removes_profile(&call));
    assert!(removes_profile(&spaced));
    assert!(!removes_profile(
        "// env_remove of LLVM_PROFILE_FILE is forbidden\n"
    ));
    assert!(!removes_profile(
        "check the env_remove(\"LLVM_PROFILE_FILE\") idiom\n"
    ));
}

#[test]
fn fn_headers_with_qualifiers_resolve() {
    for (header, want) in [
        ("fn plain() {", "plain"),
        ("pub(crate) async fn qux<T>(x: T) {", "qux"),
        ("    unsafe fn risky() {", "risky"),
        ("pub fn generic<A>(a: A) {", "generic"),
    ] {
        assert_eq!(fn_name_on(header), Some(want.to_string()), "{header}");
    }
    assert_eq!(fn_name_on("    let f = |x| x;"), None);
    assert_eq!(fn_name_on("    // fn comment() {"), None);
}
