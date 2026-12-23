//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/test_support/split_sources.rs

use super::testkit::*;
use super::*;

#[test]
fn production_excludes_tests_out_child() {
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "fn production_one() {}\n\nmod production_part;\n\n#[cfg(test)]\n#[path = \"foo/tests.rs\"]\nmod tests;\n",
    );
    write(
        &dir,
        "src/foo/production_part.rs",
        &child("src/foo.rs", "fn production_two() {}\n"),
    );
    write(
        &dir,
        "src/foo/tests.rs",
        &child(
            "src/foo.rs",
            "use super::*;\n\n#[test]\nfn test_only() {}\n",
        ),
    );
    let prod = production_at(dir.path(), "src/foo.rs");
    assert!(prod.contains("fn production_one() {}"), "{prod:?}");
    assert!(prod.contains("fn production_two() {}"), "{prod:?}");
    assert!(!prod.contains("test_only"), "{prod:?}");
    assert!(!prod.contains("use super::*;"), "{prod:?}");
    let full = read_at(dir.path(), "src/foo.rs");
    assert!(full.contains("test_only"), "{full:?}");
}

/// The M1.1b subdir form: a plain `#[cfg(test)] mod tests;`
/// declaration with the body in the stem subdirectory. Production
/// keeps the root's own markers and drops the moved child bytes;
/// the full read keeps both. Converted guards rely on this shape.
#[test]
fn production_excludes_plain_subdir_tests_child() {
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "fn production_target() {}\n\n#[cfg(test)]\nmod tests;\n",
    );
    write(
        &dir,
        "src/foo/tests.rs",
        &child(
            "src/foo.rs",
            "use super::*;\n\n#[test]\nfn moved_decoy() {}\n",
        ),
    );
    let prod = production_at(dir.path(), "src/foo.rs");
    assert!(prod.contains("fn production_target() {}"), "{prod:?}");
    assert!(!prod.contains("moved_decoy"), "{prod:?}");
    assert!(!prod.contains("mod tests;"), "{prod:?}");
    let full = read_at(dir.path(), "src/foo.rs");
    assert!(full.contains("fn production_target() {}"), "{full:?}");
    assert!(full.contains("moved_decoy"), "{full:?}");
}

#[test]
#[should_panic(expected = "has no module declaration")]
fn production_undeclared_child_panics() {
    let dir = tempfile::tempdir().expect("fake root");
    write(&dir, "src/foo.rs", "fn production_one() {}\n");
    write(
        &dir,
        "src/foo/orphan.rs",
        &child("src/foo.rs", "fn orphan() {}\n"),
    );
    let _ = production_at(dir.path(), "src/foo.rs");
}

#[test]
#[should_panic(expected = "ambiguous cfg")]
fn production_ambiguous_cfg_panics() {
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "#[cfg(all(test, feature = \"x\"))]\n#[path = \"foo/maybe.rs\"]\nmod maybe;\n",
    );
    write(
        &dir,
        "src/foo/maybe.rs",
        &child("src/foo.rs", "fn maybe() {}\n"),
    );
    let _ = production_at(dir.path(), "src/foo.rs");
}

#[test]
fn production_skips_compound_gated_unclaimed_sibling() {
    // Only the queried declaration is judged: an exotic gate on a
    // module no split child claims (an opt-in proof module
    // shape) must not break the split closure.
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "fn production_one() {}\n\n#[cfg(all(test, feature = \"x\"))]\nmod gated;\n\nmod part;\n\n#[cfg(test)]\nmod tests;\n",
    );
    write(&dir, "src/foo/gated.rs", "fn gated() {}\n");
    write(
        &dir,
        "src/foo/part.rs",
        &child("src/foo.rs", "fn production_two() {}\n"),
    );
    write(
        &dir,
        "src/foo/tests.rs",
        &child("src/foo.rs", "#[test]\nfn t() {}\n"),
    );
    let text = production_at(dir.path(), "src/foo.rs");
    assert!(text.contains("production_one"));
    assert!(text.contains("production_two"));
    assert!(!text.contains("fn t()"));
}

#[test]
fn production_excludes_one_line_mover_child() {
    // The mover's canonical one-line tests-out declaration (plan
    // 3.4): attributes and `mod` on a single line.
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "fn production_one() {}\n\nmod production_part;\n\n#[cfg(test)] #[path = \"foo/tests.rs\"] mod tests;\n",
    );
    write(
        &dir,
        "src/foo/production_part.rs",
        &child("src/foo.rs", "fn production_two() {}\n"),
    );
    write(
        &dir,
        "src/foo/tests.rs",
        &child(
            "src/foo.rs",
            "use super::*;\n\n#[test]\nfn test_only() {}\n",
        ),
    );
    let prod = production_at(dir.path(), "src/foo.rs");
    assert!(prod.contains("fn production_one() {}"), "{prod:?}");
    assert!(prod.contains("fn production_two() {}"), "{prod:?}");
    assert!(!prod.contains("test_only"), "{prod:?}");
    assert!(!prod.contains("use super::*;"), "{prod:?}");
    assert!(!prod.contains("mod tests;"), "{prod:?}");
}

#[test]
fn production_excludes_deep_test_grandchild() {
    let dir = tempfile::tempdir().expect("fake root");
    write(&dir, "src/foo.rs", "mod part;\n");
    write(
        &dir,
        "src/foo/part.rs",
        &child(
            "src/foo.rs",
            "fn part() {}\n\n#[cfg(test)]\nmod part_tests;\n",
        ),
    );
    write(
        &dir,
        "src/foo/part/part_tests.rs",
        &child("src/foo/part.rs", "#[test]\nfn deep_test() {}\n"),
    );
    let prod = production_at(dir.path(), "src/foo.rs");
    assert!(prod.contains("fn part() {}"), "{prod:?}");
    assert!(!prod.contains("deep_test"), "{prod:?}");
    assert!(
        read_at(dir.path(), "src/foo.rs").contains("deep_test"),
        "{prod:?}"
    );
}

#[test]
fn real_tree_headers_are_declared() {
    // Every parent header in the real tree names an existing file
    // that its parent declares (vacuous before the first split;
    // guards every split after it).
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let claimed = scan::scan_dir_at(&root, "");
    assert!(!claimed.is_empty(), "the scan found no split children");
    for (file, parent) in claimed {
        let text = read_file_at(&root, &parent);
        let ast = syn::parse_file(&text)
            .unwrap_or_else(|error| panic!("split_sources: cannot parse {parent}: {error}"));
        let declared = modmap::child_paths_from_ast(&parent, &ast);
        assert!(
            declared.contains(&file),
            "split_sources: {file} claims {parent}, which does not declare it"
        );
    }
}

#[test]
fn validate_accepts_a_declared_graph() {
    let dir = tempfile::tempdir().expect("fake root");
    write(&dir, "src/foo.rs", "mod part;\nfn root() {}\n");
    write(
        &dir,
        "src/foo/part.rs",
        &child("src/foo.rs", "fn part() {}\n"),
    );
    assert_eq!(
        validate_child_graph_at(dir.path(), "src/foo.rs"),
        Ok(vec![
            "src/foo.rs".to_string(),
            "src/foo/part.rs".to_string(),
        ])
    );
}

#[test]
fn validate_rejects_an_undeclared_header_child() {
    let dir = tempfile::tempdir().expect("fake root");
    write(&dir, "src/foo.rs", "fn root() {}\n");
    write(
        &dir,
        "src/foo/orphan.rs",
        &child("src/foo.rs", "fn orphan() {}\n"),
    );
    assert_eq!(
        validate_child_graph_at(dir.path(), "src/foo.rs"),
        Err(ChildGraphError::UndeclaredHeaderChild {
            parent: "src/foo.rs".to_string(),
            child: "src/foo/orphan.rs".to_string(),
        })
    );
}

#[test]
fn validate_rejects_a_declared_but_missing_child() {
    let dir = tempfile::tempdir().expect("fake root");
    write(&dir, "src/foo.rs", "mod missing;\nfn root() {}\n");
    assert_eq!(
        validate_child_graph_at(dir.path(), "src/foo.rs"),
        Err(ChildGraphError::MissingDeclaredChild {
            parent: "src/foo.rs".to_string(),
            name: "missing".to_string(),
        })
    );
}

#[test]
fn validate_rejects_an_unresolvable_path() {
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "#[path = \"foo/nowhere.rs\"]\nmod lost;\nfn root() {}\n",
    );
    assert_eq!(
        validate_child_graph_at(dir.path(), "src/foo.rs"),
        Err(ChildGraphError::UnresolvablePath {
            parent: "src/foo.rs".to_string(),
            name: "lost".to_string(),
            target: "src/foo/nowhere.rs".to_string(),
        })
    );
}

#[test]
fn validate_rejects_a_doubled_path() {
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "#[path = \"foo/a.rs\"]\n#[path = \"foo/b.rs\"]\nmod two;\nfn root() {}\n",
    );
    assert!(matches!(
        validate_child_graph_at(dir.path(), "src/foo.rs"),
        Err(ChildGraphError::UnresolvablePath { .. })
    ));
}

#[test]
fn validate_ignores_configurations_for_existence() {
    // An exotic gate still needs its file to exist, and existence
    // is all validation asks: classification stays with production.
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "#[cfg(all(test, feature = \"x\"))]\nmod gated;\nfn root() {}\n",
    );
    write(
        &dir,
        "src/foo/gated.rs",
        &child("src/foo.rs", "fn gated() {}\n"),
    );
    assert!(validate_child_graph_at(dir.path(), "src/foo.rs").is_ok());
}

#[test]
fn validate_reports_a_missing_root() {
    let dir = tempfile::tempdir().expect("fake root");
    assert_eq!(
        validate_child_graph_at(dir.path(), "src/nope.rs"),
        Err(ChildGraphError::MissingFile {
            file: "src/nope.rs".to_string(),
        })
    );
}

/// Adversarial split: `b_part` is declared before `a_part` but
/// sorts after it, so declaration order and path order disagree.
fn ordered_fixture(dir: &tempfile::TempDir) {
    write(
        dir,
        "src/foo.rs",
        "mod b_part;\nmod a_part;\nfn root() {}\n",
    );
    write(
        dir,
        "src/foo/b_part.rs",
        &child("src/foo.rs", "fn first() {}\n"),
    );
    write(
        dir,
        "src/foo/a_part.rs",
        &child("src/foo.rs", "fn second() {}\n"),
    );
}

#[test]
fn declaration_order_follows_mod_declarations() {
    let dir = tempfile::tempdir().expect("fake root");
    ordered_fixture(&dir);
    assert_eq!(
        declaration_order_files_at(dir.path(), "src/foo.rs"),
        Ok(vec![
            "src/foo.rs".to_string(),
            "src/foo/b_part.rs".to_string(),
            "src/foo/a_part.rs".to_string(),
        ])
    );
}

#[test]
fn ordered_text_differs_from_path_text_only_by_order() {
    let dir = tempfile::tempdir().expect("fake root");
    ordered_fixture(&dir);
    let chunks = read_chunks_at(dir.path(), "src/foo.rs").expect("valid graph");
    assert_eq!(
        chunks.iter().map(|c| c.file.as_str()).collect::<Vec<_>>(),
        vec!["src/foo.rs", "src/foo/b_part.rs", "src/foo/a_part.rs"]
    );
    let ordered = join_chunk_texts(&chunks);
    assert!(ordered.find("fn first()").unwrap() < ordered.find("fn second()").unwrap());
    let mut ordered_lines: Vec<&str> = ordered.lines().collect();
    ordered_lines.sort_unstable();
    let path_text = read_at(dir.path(), "src/foo.rs");
    let mut path_lines: Vec<&str> = path_text.lines().collect();
    path_lines.sort_unstable();
    assert_eq!(ordered_lines, path_lines);
}

#[test]
fn chunk_lines_address_chunk_text() {
    let dir = tempfile::tempdir().expect("fake root");
    ordered_fixture(&dir);
    let chunks = read_chunks_at(dir.path(), "src/foo.rs").expect("valid graph");
    let child = chunks
        .iter()
        .find(|c| c.file == "src/foo/b_part.rs")
        .expect("b_part chunk");
    let numbered: Vec<(usize, &str)> = child.lines().collect();
    assert_eq!(
        numbered[0],
        (1, "//! SPDX-License-Identifier: GPL-3.0-or-later")
    );
    assert!(
        numbered
            .iter()
            .any(|(n, l)| *n == 4 && *l == "fn first() {}")
    );
}

#[test]
fn chunks_agree_with_mirrors_up_to_order() {
    let dir = tempfile::tempdir().expect("fake root");
    ordered_fixture(&dir);
    let mut chunks = read_chunks_at(dir.path(), "src/foo.rs").expect("valid graph");
    chunks[1..].sort_by(|a, b| a.file.cmp(&b.file));
    assert_eq!(join_chunk_texts(&chunks), read_at(dir.path(), "src/foo.rs"));
}

#[test]
fn production_chunks_strip_test_children() {
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "mod part;\n#[cfg(test)]\n#[path = \"foo/tests.rs\"]\nmod tests;\nfn root() {}\n",
    );
    write(
        &dir,
        "src/foo/part.rs",
        &child("src/foo.rs", "fn part() {}\n"),
    );
    write(
        &dir,
        "src/foo/tests.rs",
        &child("src/foo.rs", "#[test]\nfn t() {}\n"),
    );
    let chunks = production_chunks_at(dir.path(), "src/foo.rs").expect("valid graph");
    assert_eq!(
        chunks.iter().map(|c| c.file.as_str()).collect::<Vec<_>>(),
        vec!["src/foo.rs", "src/foo/part.rs"]
    );
    assert!(!join_chunk_texts(&chunks).contains("fn t()"));
}

/// A test-gated child with a production-looking grandchild: the
/// grandchild's own declaration is not `#[cfg(test)]`, so only an
/// ancestor walk excludes it.
fn grandchild_fixture(dir: &tempfile::TempDir) {
    write(
        dir,
        "src/foo.rs",
        "mod part;\nfn root() {}\n#[cfg(test)]\n#[path = \"foo/tests.rs\"]\nmod tests;\n",
    );
    write(
        dir,
        "src/foo/part.rs",
        &child("src/foo.rs", "fn part() {}\n"),
    );
    write(
        dir,
        "src/foo/tests.rs",
        &child("src/foo.rs", "mod helper;\n#[test]\nfn t() {}\n"),
    );
    write(
        dir,
        "src/foo/tests/helper.rs",
        &child("src/foo/tests.rs", "fn deep() {}\n"),
    );
}

#[test]
fn production_chunks_at_excludes_test_grandchild() {
    let dir = tempfile::tempdir().expect("fake root");
    grandchild_fixture(&dir);
    let chunks = production_chunks_at(dir.path(), "src/foo.rs").expect("valid graph");
    assert_eq!(
        chunks.iter().map(|c| c.file.as_str()).collect::<Vec<_>>(),
        vec!["src/foo.rs", "src/foo/part.rs"]
    );
    let joined = join_chunk_texts(&chunks);
    assert!(!joined.contains("fn t()"), "{joined:?}");
    assert!(!joined.contains("fn deep()"), "{joined:?}");
}

#[test]
fn production_ordered_at_excludes_test_grandchild() {
    let dir = tempfile::tempdir().expect("fake root");
    grandchild_fixture(&dir);
    let ordered = production_ordered_at(dir.path(), "src/foo.rs");
    assert!(!ordered.contains("fn t()"), "{ordered:?}");
    assert!(!ordered.contains("fn deep()"), "{ordered:?}");
    assert!(ordered.contains("fn part()"), "{ordered:?}");
}

#[test]
#[should_panic(expected = "child graph invalid: undeclared_child:")]
fn production_at_undeclared_child_is_typed() {
    let dir = tempfile::tempdir().expect("fake root");
    write(&dir, "src/foo.rs", "fn root() {}\n");
    write(
        &dir,
        "src/foo/orphan.rs",
        &child("src/foo.rs", "fn orphan() {}\n"),
    );
    let _ = production_at(dir.path(), "src/foo.rs");
}

#[test]
#[should_panic(expected = "child graph invalid: unresolvable_path:")]
fn production_at_unresolvable_path_is_typed() {
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "#[path = \"foo/nowhere.rs\"]\nmod lost;\nfn root() {}\n",
    );
    let _ = production_at(dir.path(), "src/foo.rs");
}

#[test]
#[should_panic(expected = "child graph invalid: undeclared_child:")]
fn read_at_validates_the_child_graph() {
    let dir = tempfile::tempdir().expect("fake root");
    write(&dir, "src/foo.rs", "fn root() {}\n");
    write(
        &dir,
        "src/foo/orphan.rs",
        &child("src/foo.rs", "fn orphan() {}\n"),
    );
    let _ = read_at(dir.path(), "src/foo.rs");
}

#[test]
#[should_panic(expected = "child graph invalid: undeclared_child:")]
fn item_body_at_validates_the_child_graph() {
    let dir = tempfile::tempdir().expect("fake root");
    write(&dir, "src/foo.rs", "fn root() {}\n");
    write(
        &dir,
        "src/foo/orphan.rs",
        &child("src/foo.rs", "fn orphan() {}\n"),
    );
    let _ = item_body_at(dir.path(), "src/foo.rs", "root");
}

#[test]
fn explicit_root_mirrors_agree_with_cached_wrappers() {
    // The test-only explicit-root mirrors share the reader core
    // with the cached public wrappers: same root, same text.
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    assert_eq!(
        read_at(&root, "src/doctor.rs"),
        read("src/doctor.rs").to_string()
    );
    assert_eq!(
        production_at(&root, "src/doctor.rs"),
        production("src/doctor.rs").to_string()
    );
    assert_eq!(
        item_body_at(&root, "src/doctor.rs", "capability_tier"),
        item_body("src/doctor.rs", "capability_tier").to_string()
    );
}

/// True for the reader module itself, the only home a raw production
/// cut may have: the reader owns the test-module markers (as named
/// constants) and implements the cut every other guard must call.
fn manual_cut_allowlisted(rel: &str) -> bool {
    rel == "src/test_support/split_sources.rs" || rel.starts_with("src/test_support/split_sources/")
}

/// Replace string literals, char literals and `//` comments with
/// spaces (length- and line-preserving), so the verb search below
/// never fires inside them.
fn blank_strings_and_line_comments(text: &str) -> String {
    let out = text.to_owned();
    let bytes = text.as_bytes();
    // (start, one-past-end) spans to blank; computed on the
    // original so overlapping quotes never shift offsets.
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        let rest = &bytes[index..];
        if rest.starts_with(b"//") {
            let end = rest
                .iter()
                .position(|byte| *byte == b'\n')
                .map_or(bytes.len(), |offset| index + offset);
            spans.push((index, end));
            index = end;
        } else if rest[0] == b'\'' {
            // A char literal or a lifetime: blank the quote and
            // the single scalar value (or escape sequence) that
            // follows, plus a closing quote when present. Every
            // step lands on a char boundary (a multi-byte char
            // like 'é' blanks whole), so the rebuild stays valid
            // UTF-8; a fixed byte count would split the char.
            let mut end = index + 1;
            if end < bytes.len() && bytes[end] == b'\\' {
                end += 1;
                if end + 1 < bytes.len() && bytes[end] == b'u' && bytes[end + 1] == b'{' {
                    // \u{...}: run to the closing brace.
                    end += 2;
                    while end < bytes.len() && bytes[end] != b'}' {
                        end += 1;
                    }
                    end = (end + 1).min(bytes.len());
                } else if end < bytes.len() && bytes[end] == b'x' {
                    // \xHH: backslash, x, two hex digits.
                    end = (end + 3).min(bytes.len());
                } else if end < bytes.len() {
                    // Any other escape: one scalar value.
                    end += scalar_len(bytes[end]);
                    end = end.min(bytes.len());
                }
            } else if end < bytes.len() {
                // Plain char or lifetime name: one scalar value.
                end += scalar_len(bytes[end]);
                end = end.min(bytes.len());
            }
            if end < bytes.len() && bytes[end] == b'\'' {
                end += 1;
            }
            spans.push((index, end));
            index = end;
        } else if rest[0] == b'"'
            || (rest[0] == b'r' && matches!(rest.get(1), Some(b'"') | Some(b'#')))
        {
            let raw = rest[0] == b'r';
            let hashes = if raw {
                rest[1..].iter().take_while(|byte| **byte == b'#').count()
            } else {
                0
            };
            let mut end = index + usize::from(raw) + hashes + 1;
            if raw {
                while end < bytes.len() {
                    if bytes[end] == b'"'
                        && bytes[end + 1..]
                            .iter()
                            .take(hashes)
                            .all(|byte| *byte == b'#')
                    {
                        end += 1 + hashes;
                        break;
                    }
                    end += 1;
                }
            } else {
                let mut escaped = false;
                while end < bytes.len() {
                    if escaped {
                        escaped = false;
                    } else if bytes[end] == b'\\' {
                        escaped = true;
                    } else if bytes[end] == b'"' {
                        end += 1;
                        break;
                    }
                    end += 1;
                }
            }
            spans.push((index, end.min(bytes.len())));
            index = end.min(bytes.len());
        } else {
            index += 1;
        }
    }
    // Spaces only, never touching newlines: every byte stays ASCII,
    // so UTF-8 is preserved and the rebuild cannot fail.
    let mut bytes = out.into_bytes();
    for (start, end) in spans {
        for byte in &mut bytes[start..end] {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
    }
    String::from_utf8(bytes).expect("spaces preserve UTF-8")
}

/// Width in bytes of the scalar value starting at lead byte `lead`:
/// 1 for ASCII and stray continuations. The scanner only lands
/// mid-char on Unicode identifiers, where no span ever starts (every
/// branch fires on an ASCII byte), so the exact width there is
/// harmless; on a boundary the lead byte gives the true width.
fn scalar_len(lead: u8) -> usize {
    if lead < 0xC0 {
        1
    } else if lead < 0xE0 {
        2
    } else if lead < 0xF0 {
        3
    } else {
        4
    }
}

/// Byte offset of the `(` opening `verb` at `at` (ASCII whitespace
/// allowed between), or [`None`] when the occurrence is not a call.
fn verb_paren(blanked: &str, at: usize, verb: &str) -> Option<usize> {
    let mut cursor = at + verb.len();
    while blanked.as_bytes().get(cursor) == Some(&b' ') {
        cursor += 1;
    }
    (blanked.as_bytes().get(cursor) == Some(&b'(')).then_some(cursor)
}

/// One-past-end offset of the parenthesised extent opened at `open`
/// (nesting-aware, quote-aware), or [`None`] when unbalanced.
fn paren_end(text: &str, open: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    let mut index = open;
    while index < bytes.len() {
        match bytes[index] {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(index + 1);
                }
            }
            b'"' => {
                index += 1;
                let mut escaped = false;
                while index < bytes.len() {
                    if escaped {
                        escaped = false;
                    } else if bytes[index] == b'\\' {
                        escaped = true;
                    } else if bytes[index] == b'"' {
                        break;
                    }
                    index += 1;
                }
            }
            _ => {}
        }
        index += 1;
    }
    None
}

/// True when `line` (already comment-free) holds a test-module marker
/// literal: a string literal naming `mod tests` (every inline and
/// file-backed shape), or the split-era `#[cfg(test)]` + `#[path]`
/// pair that locates a file-backed declaration. A bare
/// `#[cfg(test)]` (a fenced function or item, not a module cut)
/// never matches.
fn marker_literal_on(line: &str) -> bool {
    line.contains('"')
        && (line.contains("mod tests")
            || (line.contains("#[cfg(test)]") && line.contains("#[path")))
}

/// 1-based lines holding a manual production cut: a `split_once(`/`.find(`
/// call whose argument list names a test-module marker, either as a
/// string literal, as one of the reader's marker constants, or (for
/// identifier arguments, the prearm/scan shapes) with such a literal
/// within 5 lines above. Comment-only matches never count. Shapes
/// outside the verbs (`split`, `replace`, `contains`, `position`) and
/// markers threaded farther than 5 lines are out of scope by design;
/// the census grep in the class-closure report remains their backstop.
fn manual_cut_lines(text: &str) -> Vec<usize> {
    let blanked = blank_strings_and_line_comments(text);
    let lines: Vec<&str> = text.lines().collect();
    // Line-start offsets for byte→line mapping.
    let mut starts = vec![0usize];
    for (offset, byte) in text.bytes().enumerate() {
        if byte == b'\n' {
            starts.push(offset + 1);
        }
    }
    let line_of = |offset: usize| -> usize {
        starts
            .iter()
            .rposition(|start| *start <= offset)
            .unwrap_or(0)
            + 1
    };
    let mut hits = Vec::new();
    for verb in ["split_once", "find"] {
        let mut from = 0;
        while let Some(found) = blanked[from..].find(verb) {
            let at = from + found;
            from = at + verb.len();
            // Part of a longer identifier (`rfind`, `find_map`)? The
            // paren check below already rejects `find_map`; `rfind`
            // needs the explicit guard.
            if at > 0 {
                let prev = blanked.as_bytes()[at - 1];
                if prev.is_ascii_alphanumeric() || prev == b'_' {
                    continue;
                }
            }
            let Some(open) = verb_paren(&blanked, at, verb) else {
                continue;
            };
            let Some(end) = paren_end(text, open) else {
                continue;
            };
            let extent = &text[open..end];
            let literal_hit = marker_literal_on(extent);
            let const_hit = extent
                .split(|char: char| !(char.is_ascii_alphanumeric() || char == '_'))
                .any(|token| token == "MOD_TESTS_MARKER" || token == "PUB_MOD_TESTS_MARKER");
            if literal_hit || const_hit {
                hits.push(line_of(at));
                continue;
            }
            // Identifier arguments: a marker literal nearby above.
            if !extent.contains('"') && !extent.contains('|') {
                let line = line_of(at);
                let from = line.saturating_sub(5);
                let nearby = lines
                    .get(from.saturating_sub(1)..line.saturating_sub(1))
                    .unwrap_or(&[]);
                if nearby.iter().any(|line| {
                    let code = match line.find("//") {
                        Some(cut) => &line[..cut],
                        None => line,
                    };
                    marker_literal_on(code)
                }) {
                    hits.push(line);
                }
            }
        }
    }
    hits.sort();
    hits.dedup();
    hits
}

/// No manual production cut survives outside the reader: every guard
/// that reads production text of a source file goes through the
/// split-aware reader, so moves and splits cannot blind it.
#[test]
fn no_manual_production_cuts_outside_the_reader() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut hits = Vec::new();
    for top in ["src", "tests"] {
        let mut stack = vec![root.join(top)];
        while let Some(dir) = stack.pop() {
            let entries = std::fs::read_dir(&dir).expect("readable source dir");
            for entry in entries {
                let entry = entry.expect("readable entry");
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                if path.extension().is_none_or(|ext| ext != "rs") {
                    continue;
                }
                let rel = path
                    .strip_prefix(&root)
                    .expect("under root")
                    .display()
                    .to_string();
                if manual_cut_allowlisted(&rel) {
                    continue;
                }
                let text = std::fs::read_to_string(&path).expect("readable source");
                for line in manual_cut_lines(&text) {
                    hits.push(format!("{rel}:{line}"));
                }
            }
        }
    }
    hits.sort();
    assert!(
        hits.is_empty(),
        "manual production cuts outside split_sources (convert to the reader):\n{}",
        hits.join("\n")
    );
}

/// Killing fixture for the cut scan: every historical cut shape flags,
/// and every legitimate neighbour shape stays clean.
#[test]
fn manual_cut_scan_finds_every_cut_shape() {
    // Inline literals, both verbs, both needles.
    assert_eq!(
        manual_cut_lines("let p = s.split_once(\"#[cfg(test)]\\nmod tests\").unwrap().0;\n"),
        vec![1]
    );
    assert_eq!(
        manual_cut_lines("let c = s.find(\"#[cfg(test)]\\nmod tests {\").unwrap();\n"),
        vec![1]
    );
    assert_eq!(
        manual_cut_lines("let c = s.find(\"pub(crate) mod tests\").unwrap();\n"),
        vec![1]
    );
    // Reader constants.
    assert_eq!(
        manual_cut_lines("let h = t.split_once(MOD_TESTS_MARKER);\n"),
        vec![1]
    );
    // Variable-held needles (the prearm shape) and closure-threaded
    // arrays (the scan shape).
    assert_eq!(
        manual_cut_lines("let marker = \"#[cfg(test)]\\nmod tests {\";\nlet c = s.find(marker);\n"),
        vec![2]
    );
    assert_eq!(
        manual_cut_lines(
            "let cut = [\"#[cfg(test)]\\nmod tests {\", \"#[cfg(test)]\\n#[path\"]\n    .into_iter()\n    .filter_map(|pat| s.find(pat))\n    .min();\n"
        ),
        vec![3]
    );
    // Multi-line calls: the literal stays inside the parens.
    assert_eq!(
        manual_cut_lines(
            "let p = s\n    .split_once(\n        \"#[cfg(test)]\\nmod tests\",\n    )\n    .unwrap();\n"
        ),
        vec![2]
    );
    // Negatives: unrelated verbs, other string methods, comments,
    // closures, and literals far from any verb.
    assert!(manual_cut_lines("let p = s.split_once(\"fn \").unwrap().0;\n").is_empty());
    assert!(manual_cut_lines("let p = s.split(\"#[cfg(test)]\\nmod tests\").next();\n").is_empty());
    assert!(manual_cut_lines("let p = s.replace(\"mod tests {\", \"x\");\n").is_empty());
    assert!(manual_cut_lines("let c = lines.iter().find(|l| l.is_empty());\n").is_empty());
    assert!(manual_cut_lines("let c = s.rfind(\"x\").unwrap();\n").is_empty());
    assert!(
        manual_cut_lines("// split_once(\"#[cfg(test)]\\nmod tests\")\nfn f() {}\n").is_empty()
    );
    assert!(
        manual_cut_lines("let msg = \"no mod tests here\";\nlet c = s.find(\":\");\n").is_empty()
    );
    assert!(
            manual_cut_lines(
                "const M: &str = \"#[cfg(test)]\\nmod tests\";\nfn f() {}\nfn g() {}\nfn h() {}\nfn i() {}\nfn j() {}\nfn k() {}\nlet c = s.find(x);\n"
            )
            .is_empty()
        );
}

/// The marker predicate stays tight: a fenced-function header
/// (`#[cfg(test)]` plus `fn`, no module) never flags, while the
/// split-era `#[cfg(test)]` plus `#[path]` fragment still does.
#[test]
fn marker_predicate_rejects_fenced_functions() {
    // The transport-boundaries shape: find of a fenced helper.
    assert!(
            manual_cut_lines(
                "let header = \"#[cfg(test)]\\n    pub(crate) fn deliver_for_test(\";\nlet begin = source.find(header).unwrap();\n"
            )
            .is_empty()
        );
    // The lone split-era fragment still flags.
    assert_eq!(
        manual_cut_lines("let pat = \"#[cfg(test)]\\n#[path\";\nlet c = s.find(pat);\n"),
        vec![2]
    );
}

/// The blank-er steps whole scalar values: a multi-byte char blanks
/// whole (a fixed byte count would split it and panic the rebuild),
/// escapes run their full length, and lifetimes lose only the quote
/// plus one char, which forms no verb.
#[test]
fn blanker_keeps_char_boundaries() {
    // 'é' is two bytes in UTF-8: quote + both bytes + quote.
    let blanked = blank_strings_and_line_comments("f('é');\n");
    assert_eq!(blanked, "f(    );\n");
    assert_eq!(blanked.len(), "f('é');\n".len());
    // Unicode and hex escapes blank through their terminator.
    let input = "let a = '\\u{fffd}'; let b = '\\x41';\n";
    let blanked = blank_strings_and_line_comments(input);
    assert_eq!(blanked.len(), input.len(), "length-preserving");
    for needle in ['\'', '\\', 'u', '{', '}', 'f', 'd', 'x', '4', '1'] {
        assert!(!blanked.contains(needle), "literal char blanked");
    }
    assert!(blanked.starts_with("let a = "));
    assert!(blanked.ends_with(";\n"));
    // Lifetimes: quote plus one char blanked, nothing else moves.
    let input = "fn f<'a>(x: &'a str) {}\n";
    let blanked = blank_strings_and_line_comments(input);
    assert_eq!(blanked.len(), input.len());
    assert!(!blanked.contains('\''));
    assert!(blanked.contains("fn f<"));
    assert!(blanked.contains("str) {}"));
}

fn part_line(target: &str) -> String {
    format!("include!(\"{target}\");\n")
}

/// Cutting a file into parts and reading it back is the identity, for
/// parts of the module itself and of an inline module in it.
#[test]
fn parts_read_back_as_the_uncut_file() {
    let uncut = "use super::*;\n\nfn a() {\n    stop();\n    read();\n}\n\nmod inner {\n    fn b() {}\n}\nfn c() {}\n";
    let whole = tempfile::tempdir().expect("fake root");
    write(&whole, "src/foo.rs", uncut);
    let cut = tempfile::tempdir().expect("fake root");
    write(
        &cut,
        "src/foo.rs",
        &format!(
            "use super::*;\n{}\nmod inner {{\n    {}}}\n{}",
            part_line("foo/part_001.rs"),
            part_line("foo/part_002.rs"),
            part_line("foo/part_003.rs"),
        ),
    );
    write(
        &cut,
        "src/foo/part_001.rs",
        "\nfn a() {\n    stop();\n    read();\n}\n",
    );
    write(&cut, "src/foo/part_002.rs", "    fn b() {}\n");
    write(&cut, "src/foo/part_003.rs", "fn c() {}\n");
    assert_eq!(read_at(cut.path(), "src/foo.rs"), uncut);
    assert_eq!(
        items_in_at(cut.path(), "src/foo.rs"),
        items_in_at(whole.path(), "src/foo.rs")
    );
    assert_eq!(
        item_body_at(cut.path(), "src/foo.rs", "fn a"),
        item_body_at(whole.path(), "src/foo.rs", "fn a")
    );
}

/// A test child cut into parts stays out of the production text.
#[test]
fn production_excludes_parts_of_a_test_child() {
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "fn shipped() {}\n\n#[cfg(test)]\nmod tests;\n",
    );
    write(
        &dir,
        "src/foo/tests.rs",
        &child("src/foo.rs", &part_line("tests/part_001.rs")),
    );
    write(&dir, "src/foo/tests/part_001.rs", "fn planted() {}\n");
    assert!(!production_at(dir.path(), "src/foo.rs").contains("planted"));
    assert!(read_at(dir.path(), "src/foo.rs").contains("fn planted() {}"));
}

#[test]
#[should_panic(expected = "missing part src/foo/part_002.rs")]
fn missing_part_panics() {
    let dir = tempfile::tempdir().expect("fake root");
    write(&dir, "src/foo.rs", &part_line("foo/part_002.rs"));
    read_at(dir.path(), "src/foo.rs");
}

/// Only the generated shape is joined; other includes stay as written.
#[test]
fn only_generated_part_includes_are_joined() {
    for target in ["frag.rs", "part_001.rs", "foo/part_.rs", "foo/part_1a.rs"] {
        assert_eq!(part_include_target(part_line(target).trim()), None);
        let dir = tempfile::tempdir().expect("fake root");
        write(&dir, "src/foo.rs", &part_line(target));
        assert_eq!(read_at(dir.path(), "src/foo.rs"), part_line(target));
    }
    assert_eq!(
        part_include_target(part_line("foo/part_012.rs").trim()),
        Some("foo/part_012.rs")
    );
}

/// A split child's path visibility reads as the `pub(super)` it replaced;
/// wider scopes and files that are no split child stay as written.
#[test]
fn split_child_path_visibility_reads_as_super() {
    let dir = tempfile::tempdir().expect("fake root");
    let body = "pub(in crate::a::b) fn moved() {}\npub(crate) fn wide() {}\n";
    write(&dir, "src/foo.rs", &format!("mod part;\n{body}"));
    write(&dir, "src/foo/part.rs", &child("src/foo.rs", body));
    let chunks = read_chunks_at(dir.path(), "src/foo.rs").expect("chunks");
    assert!(chunks[0].text.ends_with(body));
    assert!(
        chunks[1]
            .text
            .ends_with("\npub(super) fn moved() {}\npub(crate) fn wide() {}\n")
    );
}
