//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Architecture guards (v0.8.0 P0): the allowlist-v1 byte-identity pin.
//!
//! Golden renderer snapshots land in this file after the port, mem-b2,
//! handle-table and keyrow-yield lanes land; Wave 0 carries only the sha pin.

use sha2::{Digest as _, Sha256};

// Split children (change 9): this file is a test-target root, so plain
// `mod` declarations would resolve beside it; the `#[path]` form keeps
// the children in their stem directory.
#[path = "architecture_guards/include_allow.rs"]
mod include_allow;
#[path = "architecture_guards/mod_guard.rs"]
mod mod_guard;
#[path = "architecture_guards/reader_scan.rs"]
mod reader_scan;
#[path = "../src/test_support/split_sources.rs"]
mod split_sources;
#[path = "../src/test_support/test_paths.rs"]
mod test_paths;

/// Pinned sha256 of `docs/privacy/allowlist-v1.md` (Global Constraints).
const ALLOWLIST_V1_SHA256: &str =
    "26940546a4962008778650f66550d93e62f6228decc166fe8fba845a70b0df6e";

#[test]
fn allowlist_v1_sha256_pin() {
    let bytes =
        std::fs::read("docs/privacy/allowlist-v1.md").expect("read docs/privacy/allowlist-v1.md");
    let digest = Sha256::digest(&bytes);
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(
        hex, ALLOWLIST_V1_SHA256,
        "docs/privacy/allowlist-v1.md changed: got {hex}, want {ALLOWLIST_V1_SHA256}"
    );
}

use std::collections::BTreeSet;

/// Files that may change `RLIMIT_NOFILE` anywhere: the shared helper is
/// the only test-side owner, and the integration-test crate cannot link a
/// `cfg(test)` lib module.
const SETRLIMIT_ALLOWED_FILES: &[&str] = &[
    "src/test_support/isolation.rs",
    "tests/capture_stderr_delivery.rs",
];

/// Exact whitespace-normalized statements after
/// `libc::setrlimit(libc::RLIMIT_NOFILE` for the production raise sites
/// reserved for their own lane. Matching the whole statement keeps a new
/// raw change in a test module of the same file from hiding behind the
/// file-level allowance.
const SETRLIMIT_ALLOWED_SITES: &[(&str, &str)] = &[
    (
        "src/fd_budget.rs",
        ",&next)}!=0{returnErr(std::io::Error::last_os_error().to_string());}Ok(())",
    ),
    (
        "src/process.rs",
        ",&raised)}==0{Ok(limit.rlim_max.min(usize::MAXaslibc::rlim_t)asusize)}else{Ok(limit.rlim_cur.min(usize::MAXaslibc::rlim_t)asusize)}",
    ),
];

/// Every remaining specialized re-exec child gate that is not a plain
/// isolated test body (readiness protocols, watchdogs, PTY fixtures), so a
/// new gate must use `src/test_support/isolation.rs` instead.
const CHILD_GATES_ALLOWED: &[(&str, &str)] = &[
    (
        "src/discovery/noise.rs",
        "P11SCOPE_DISCOVERY_NOISE_REPORT_CHILD",
    ),
    ("src/inventory/capture_tests.rs", "P11SCOPE_COUNT_CHILD"),
    ("src/inventory/capture_tests.rs", "P11SCOPE_STOPFLAG_CHILD"),
    (
        "src/inventory/dashboard_tests.rs",
        "P11SCOPE_DASHBOARD_STDIO_CHILD",
    ),
    (
        "src/inventory/diff/input_tests.rs",
        "P11SCOPE_DIFF_FIFO_CHILD",
    ),
    ("src/inventory/tests.rs", "P11SCOPE_CGROUP_STOP_TEST_CHILD"),
    ("src/inventory/tests.rs", "P11SCOPE_DASHBOARD_CANCEL_CHILD"),
    ("src/inventory/tests.rs", "P11SCOPE_NAMESPACE_OUTPUT_CHILD"),
    (
        "src/metrics/counter_reader.rs",
        "P11SCOPE_A27_SOFT1024_CHILD",
    ),
    (
        "src/metrics/counter_reader.rs",
        "P11SCOPE_SOFT1024_CHILD_DONE",
    ),
    (
        "src/run/cancellation_tests.rs",
        "P11SCOPE_CANCEL_MARKER_CHILD",
    ),
    (
        "src/run/diagnostics.rs",
        "P11SCOPE_CLEANUP_DIAGNOSTIC_CHILD",
    ),
    (
        "src/test_support/isolation.rs",
        "P11SCOPE_TEST_ISOLATED_CHILD",
    ),
    (
        "tests/identity_iter_standalone.rs",
        "P11SCOPE_PROBE_SHADOW_CHILD",
    ),
];

fn rust_sources(root: &str) -> Vec<(String, String)> {
    fn visit(dir: &std::path::Path, out: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(dir).expect("read source directory") {
            let path = entry.expect("source entry").path();
            if path.is_dir() {
                visit(&path, out);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                let relative = path
                    .strip_prefix(std::env::current_dir().expect("workspace root"))
                    .expect("source path under the workspace")
                    .to_string_lossy()
                    .into_owned();
                if relative != "tests/architecture_guards.rs" {
                    let text = std::fs::read_to_string(&path).expect("read Rust source");
                    out.push((relative, text));
                }
            }
        }
    }
    let mut out = Vec::new();
    visit(
        &std::path::Path::new(root)
            .canonicalize()
            .expect("canonical source root"),
        &mut out,
    );
    out.sort();
    out
}

fn setrlimit_violations(sources: &[(String, String)]) -> Vec<String> {
    let needle = concat!("libc::setrlimit(", "libc::RLIMIT_NOFILE");
    let mut violations = Vec::new();
    for (path, text) in sources {
        if SETRLIMIT_ALLOWED_FILES.contains(&path.as_str()) {
            continue;
        }
        // Whitespace-normalized copy (comment-only lines dropped) so a call
        // split across lines is matched too. `line_starts` maps compact
        // offsets back to source lines for the report.
        let mut compact = String::new();
        let mut line_starts = vec![(0usize, 1usize)];
        for (index, line) in text.lines().enumerate() {
            if line.trim_start().starts_with("//") {
                continue;
            }
            line_starts.push((compact.len(), index + 1));
            compact.extend(line.chars().filter(|character| !character.is_whitespace()));
        }
        let mut search = 0;
        while let Some(offset) = compact[search..].find(needle) {
            let at = search + offset;
            let allowed = SETRLIMIT_ALLOWED_SITES.iter().any(|(site, suffix)| {
                *site == path.as_str() && compact[at + needle.len()..].starts_with(suffix)
            });
            if !allowed {
                let line = line_starts
                    .iter()
                    .rev()
                    .find(|(start, _)| *start <= at)
                    .map(|(_, line)| *line)
                    .unwrap_or(1);
                violations.push(format!("{path}:{line}"));
            }
            search = at + needle.len();
        }
    }
    violations
}

fn child_gate_violations(sources: &[(String, String)]) -> Vec<String> {
    let allowed: BTreeSet<(&str, &str)> = CHILD_GATES_ALLOWED.iter().copied().collect();
    let mut violations = Vec::new();
    for (path, text) in sources {
        for (line_number, line) in text.lines().enumerate() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("//") {
                continue;
            }
            let mut rest = line;
            while let Some(quote) = rest.find('"') {
                rest = &rest[quote + 1..];
                if let Some(name) = rest.strip_prefix("P11SCOPE_") {
                    let end = name
                        .find(|character: char| {
                            !(character.is_ascii_uppercase()
                                || character.is_ascii_digit()
                                || character == '_')
                        })
                        .unwrap_or(name.len());
                    let name = format!("P11SCOPE_{}", &name[..end]);
                    if name.contains("CHILD") && !allowed.contains(&(path.as_str(), name.as_str()))
                    {
                        violations.push(format!("{path}:{} {name}", line_number + 1));
                    }
                }
            }
        }
    }
    violations
}

#[test]
fn raw_fd_limit_guards_stay_in_the_shared_helper() {
    let sources = rust_sources("src");
    let mut sources = sources;
    sources.extend(rust_sources("tests"));
    assert_eq!(
        setrlimit_violations(&sources),
        Vec::<String>::new(),
        "setrlimit(RLIMIT_NOFILE) outside src/test_support/isolation.rs"
    );
}

#[test]
fn reexec_child_gates_stay_in_the_shared_helper() {
    let mut sources = rust_sources("src");
    sources.extend(rust_sources("tests"));
    assert_eq!(
        child_gate_violations(&sources),
        Vec::<String>::new(),
        "a new re-exec child gate must use src/test_support/isolation.rs"
    );
}

#[test]
fn isolation_architecture_guard_detects_planted_violations() {
    let planted = vec![(
        "src/planted.rs".to_string(),
        "let _ = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) };\n\
         const CHILD: &str = \"P11SCOPE_PLANTED_CHILD\";"
            .to_string(),
    )];
    assert_eq!(
        setrlimit_violations(&planted),
        vec!["src/planted.rs:1".to_string()]
    );
    assert_eq!(
        child_gate_violations(&planted),
        vec!["src/planted.rs:2 P11SCOPE_PLANTED_CHILD".to_string()]
    );
    // A production-file allowance is per statement, so a test module in
    // that file cannot add a raw limit change under its cover.
    let planted_in_production_file = vec![(
        "src/fd_budget.rs".to_string(),
        "mod tests {\n    fn raw() {\n        let _ = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &saved) };\n    }\n}"
            .to_string(),
    )];
    assert_eq!(
        setrlimit_violations(&planted_in_production_file),
        vec!["src/fd_budget.rs:3".to_string()]
    );
    // A call split across lines is still one statement to the scanner.
    let planted_multiline = vec![(
        "src/planted.rs".to_string(),
        "let _ = unsafe {\n    libc::setrlimit(\n        libc::RLIMIT_NOFILE,\n        &saved,\n    )\n};"
            .to_string(),
    )];
    assert_eq!(
        setrlimit_violations(&planted_multiline),
        vec!["src/planted.rs:2".to_string()]
    );
    let allowed = vec![(
        "src/test_support/isolation.rs".to_string(),
        "libc::setrlimit(libc::RLIMIT_NOFILE, &next);\n\
         const CHILD_ENV: &str = \"P11SCOPE_TEST_ISOLATED_CHILD\";"
            .to_string(),
    )];
    assert!(setrlimit_violations(&allowed).is_empty());
    assert!(child_gate_violations(&allowed).is_empty());
}

/// The collectors whose deep-scan cap decision must go through the one
/// census rule, with the marker that starts each file's inline test
/// module (production text is everything before it).
const CENSUS_COLLECTORS: &[(&str, &str)] = &[
    ("src/inspect_system.rs", "#[cfg(test)]\nmod tests {"),
    (
        "src/inspect_system/inventory_cgroup.rs",
        "#[cfg(test)]\nmod tests {",
    ),
];

/// One owner for the census cap rule: `census_over_cap` is defined once,
/// counts user processes through `user_process_pids`, and every collector
/// calls it instead of comparing a raw pid count with its cap.
/// `production_overrides` substitutes helper-read production text per
/// collector (the real test reads through the helper so splits stay
/// covered); collectors without an override are cut at their inline
/// test marker (the planted test passes synthetic sources).
fn census_cap_violations(
    sources: &[(String, String)],
    production_overrides: &[(&str, &str)],
) -> Vec<String> {
    let mut violations = Vec::new();
    let owners: Vec<&(String, String)> = sources
        .iter()
        .filter(|(_, text)| text.contains("fn census_over_cap("))
        .collect();
    if owners.len() != 1 {
        violations.push(format!(
            "census_over_cap defined {} times (want exactly once)",
            owners.len()
        ));
    }
    for (path, text) in &owners {
        let body = &text[text.find("fn census_over_cap(").unwrap()..];
        let body = &body[..body.find("\n}\n").unwrap_or(body.len())];
        if !body.contains("user_process_pids(") {
            violations.push(format!(
                "{path}: census_over_cap does not count user processes"
            ));
        }
    }
    for (collector, test_marker) in CENSUS_COLLECTORS {
        let production;
        if let Some((_, supplied)) = production_overrides
            .iter()
            .find(|(path, _)| path == collector)
        {
            production = supplied.to_string();
        } else {
            let Some((_, text)) = sources.iter().find(|(path, _)| path == collector) else {
                violations.push(format!("{collector}: missing"));
                continue;
            };
            production = text.split(test_marker).next().unwrap_or(text).to_string();
        };
        // The owner's own body is the rule itself, not a bypass of it.
        let production = match production.find("fn census_over_cap(") {
            Some(start) => {
                let end = production[start..]
                    .find("\n}\n")
                    .map_or(production.len(), |end| start + end);
                format!("{}{}", &production[..start], &production[end..])
            }
            None => production,
        };
        let compact: String = production
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .flat_map(|line| line.chars().filter(|character| !character.is_whitespace()))
            .collect();
        if !compact.contains("census_over_cap(") {
            violations.push(format!(
                "{collector}: cap decision bypasses census_over_cap"
            ));
        }
        for raw in [".len()>cap", ".len()>max_scan_pids"] {
            if compact.contains(raw) {
                violations.push(format!("{collector}: raw census comparison `{raw}`"));
            }
        }
    }
    violations
}

#[test]
fn census_cap_rule_has_one_owner() {
    let sources = rust_sources("src");
    let overrides = [
        (
            "src/inspect_system.rs",
            split_sources::production("src/inspect_system.rs"),
        ),
        (
            "src/inspect_system/inventory_cgroup.rs",
            split_sources::production("src/inspect_system/inventory_cgroup.rs"),
        ),
    ];
    for (collector, _) in CENSUS_COLLECTORS {
        assert!(
            overrides.iter().any(|(path, _)| path == collector),
            "census test must read every collector through the helper: {collector} unlisted"
        );
    }
    assert_eq!(
        census_cap_violations(&sources, &overrides),
        Vec::<String>::new(),
        "every collector's deep-scan cap must go through census_over_cap"
    );
}

#[test]
fn census_cap_guard_detects_planted_violations() {
    let owner = (
        "src/inspect_system.rs".to_string(),
        "pub(crate) fn census_over_cap(pids: &[u32], proc_root: &Path, cap: usize) -> bool {\n    \
         user_process_pids(pids, proc_root).len() > cap\n}\n\
         fn collect() { let cap_hit = census_over_cap(&pids, root, cap); }\n\
         #[cfg(test)]\nmod tests {\n    fn twin() { assert!(pids.len() > cap); }\n}\n"
            .to_string(),
    );
    let cgroup = (
        "src/inspect_system/inventory_cgroup.rs".to_string(),
        "fn collect() { let cap_hit = census_over_cap(&pids, root, cap); }\n".to_string(),
    );
    assert!(census_cap_violations(&[owner.clone(), cgroup.clone()], &[]).is_empty());
    // A collector comparing its raw pid count with the cap.
    let raw = (
        "src/inspect_system/inventory_cgroup.rs".to_string(),
        "fn collect() {\n    let cap_hit = pids.len()\n        > cap;\n}\n".to_string(),
    );
    assert_eq!(
        census_cap_violations(&[owner.clone(), raw], &[]),
        vec![
            "src/inspect_system/inventory_cgroup.rs: cap decision bypasses census_over_cap"
                .to_string(),
            "src/inspect_system/inventory_cgroup.rs: raw census comparison `.len()>cap`"
                .to_string(),
        ]
    );
    // A second owner, and an owner that counts every pid.
    let second = (
        "src/discovery/census.rs".to_string(),
        "fn census_over_cap(pids: &[u32], cap: usize) -> bool {\n    pids.len() > cap\n}\n"
            .to_string(),
    );
    assert_eq!(
        census_cap_violations(&[owner, cgroup, second], &[]),
        vec![
            "census_over_cap defined 2 times (want exactly once)".to_string(),
            "src/discovery/census.rs: census_over_cap does not count user processes".to_string(),
        ]
    );
}

/// Lines of `text` covered by `#[cfg(test)]`-gated module declarations.
/// File-backed declarations contribute wiring only (the attribute
/// lines plus the `mod` line); inline modules contribute their whole
/// span, since the gate covers the body too. Everything else that
/// names the helper is real use.
fn gated_mod_lines(text: &str) -> std::collections::BTreeSet<usize> {
    use syn::spanned::Spanned as _;
    let mut lines = std::collections::BTreeSet::new();
    let Ok(ast) = syn::parse_file(text) else {
        return lines;
    };
    struct Find<'a> {
        lines: &'a mut std::collections::BTreeSet<usize>,
    }
    impl<'ast> syn::visit::Visit<'ast> for Find<'_> {
        fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
            let gated = node.attrs.iter().any(|attr| {
                attr.path().is_ident("cfg")
                    && matches!(&attr.meta, syn::Meta::List(list) if list.tokens.to_string().trim() == "test")
            });
            if gated {
                // The item span starts at its attributes; the module
                // name's own span is the `mod` line.
                for attr in &node.attrs {
                    self.lines.insert(attr.span().start().line);
                }
                if node.content.is_none() {
                    self.lines.insert(node.ident.span().start().line);
                } else {
                    let start = node.ident.span().start().line;
                    let end = node.span().end().line;
                    for line in start..=end {
                        self.lines.insert(line);
                    }
                }
            }
            syn::visit::visit_item_mod(self, node);
        }
    }
    let mut find = Find { lines: &mut lines };
    syn::visit::visit_file(&mut find, &ast);
    lines
}

/// Offending production lines of one file for rule H8: lines that name
/// the helper outside gated module declarations. The head comes from
/// the reader (the walk finds split children as files; test-only files
/// are skipped by path, never read), and gating is computed on that
/// same head, so both sides share production coordinates (the reader
/// strips gated declarations, which would shift source line numbers).
/// Reported lines are production lines for the same reason.
fn h8_file_lines(path: &str, text: &str) -> Vec<usize> {
    let head = split_sources::production_of_one(path, text);
    if !head.contains("split_sources") {
        return Vec::new();
    }
    let gated = gated_mod_lines(&head);
    head.lines()
        .enumerate()
        .filter(|(index, line)| line.contains("split_sources") && !gated.contains(&(index + 1)))
        .map(|(index, _)| index + 1)
        .collect()
}

fn h8_violations(sources: &[(String, String)]) -> Vec<String> {
    let mut violations = Vec::new();
    for (path, text) in sources {
        if test_paths::is_test_path(path) {
            continue;
        }
        let lines = h8_file_lines(path, text);
        if !lines.is_empty() {
            violations.push(format!(
                "{path}: production names split_sources at {lines:?}"
            ));
        }
    }
    violations
}

/// Rule H8: production code never names the test-only split-source reader.
/// Test-only files per `architecture/test-paths.txt` may name it;
/// every other file under `src/` must not name it in production text.
#[test]
fn production_code_never_names_split_sources() {
    let violations = h8_violations(&rust_sources("src"));
    assert!(
        violations.is_empty(),
        "production code must never name split_sources (rule H8):\n{}",
        violations.join("\n")
    );
}

#[test]
fn h8_guard_detects_planted_violations() {
    let gated_wiring = (
        "src/wired.rs".to_string(),
        "#[cfg(test)]\npub(crate) mod split_sources;\nfn production() {}\n".to_string(),
    );
    assert!(h8_violations(&[gated_wiring]).is_empty());
    let ungated_wiring = (
        "src/wired.rs".to_string(),
        "pub(crate) mod split_sources;\nfn production() {}\n".to_string(),
    );
    assert_eq!(
        h8_violations(&[ungated_wiring]),
        vec!["src/wired.rs: production names split_sources at [1]".to_string()]
    );
    let real_use = (
        "src/wired.rs".to_string(),
        "use crate::test_support::split_sources;\nfn production() {}\n".to_string(),
    );
    assert_eq!(
        h8_violations(&[real_use]),
        vec!["src/wired.rs: production names split_sources at [1]".to_string()]
    );
    // Built with concat! so this file's own text never contains a
    // helper-call-shaped string for the swap checker to trip on.
    let helper_call = (
        "src/wired.rs".to_string(),
        concat!(
            "fn production() {\n    let _ = split_sources",
            "::read(\"src/a.rs\");\n}\n"
        )
        .to_string(),
    );
    assert_eq!(
        h8_violations(&[helper_call]),
        vec!["src/wired.rs: production names split_sources at [2]".to_string()]
    );
    let inline_mod = (
        "src/wired.rs".to_string(),
        "fn production() {}\n#[cfg(test)]\nmod tests {\n    use super::split_sources;\n}\n"
            .to_string(),
    );
    assert!(h8_violations(&[inline_mod]).is_empty());
    // An inline test module under another name is test code too: its
    // body never reports (the depcheck-twin shape).
    let inline_named_test_mod = (
        "src/wired.rs".to_string(),
        "fn production() {}\n#[cfg(test)]\nmod twin_tests {\n    use super::split_sources;\n}\n"
            .to_string(),
    );
    assert!(h8_violations(&[inline_named_test_mod]).is_empty());
    // Gating shares the head's coordinates: stripped declarations
    // above must not shift the inline body onto production lines
    // (the shifted mention would otherwise report).
    let stripped_shifted_mod = (
        "src/wired.rs".to_string(),
        "#[cfg(test)]\nmod a;\n#[cfg(test)]\nmod b;\nfn production() {}\nfn more() {}\n#[cfg(test)]\nmod twin {\n    use super::split_sources;\n}\n"
            .to_string(),
    );
    assert!(h8_violations(&[stripped_shifted_mod]).is_empty());
    // Exotic gated visibility the line strip misses still counts as
    // wiring via the parsed gate (the strip backstop).
    let exotic_wiring = (
        "src/wired.rs".to_string(),
        "#[cfg(test)]\npub(in crate) mod split_sources;\nfn production() {}\n".to_string(),
    );
    assert!(h8_violations(&[exotic_wiring]).is_empty());
}

/// Refusal kinds `movecheck` prints that the split-proof refusal allowlist
/// may name. Pinned so a tool rewording breaks loudly here and in the
/// gate's exact match instead of silently mismatching.
const MOVECHECK_REFUSAL_KINDS: [&str; 3] = [
    "`#[path]` attribute in a compared file (loader unmodeled)",
    "inline module inner attributes",
    "use super::*; in a split root (facade provenance unprovable)",
];

/// Data rows of `architecture/movecheck-refusals.tsv` text: (1-based line
/// number, line) with `#` comments and blank lines skipped.
fn refusals_data_rows(text: &str) -> Vec<(usize, &str)> {
    text.lines()
        .enumerate()
        .filter_map(|(index, line)| {
            if line.is_empty() || line.starts_with('#') {
                None
            } else {
                Some((index + 1, line))
            }
        })
        .collect()
}

/// Validate `architecture/movecheck-refusals.tsv` text: one
/// `sha<tab>kind<tab>proof` row per line (`#` comments and blank lines
/// skipped), full-length unique lowercase SHAs, known kinds, `path:line`
/// proofs with a numeric positive line. Every violation names its 1-based
/// line; empty means consistent.
fn refusals_violations(text: &str) -> Vec<String> {
    let mut violations = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for (number, line) in refusals_data_rows(text) {
        let columns: Vec<&str> = line.split('\t').collect();
        if columns.len() != 3 {
            violations.push(format!("line {number}: want sha<tab>kind<tab>proof"));
            continue;
        }
        let (sha, kind, proof) = (columns[0], columns[1], columns[2]);
        if sha.len() != 40
            || !sha
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            violations.push(format!("line {number}: SHA is not 40 hex digits"));
        } else if !seen.insert(sha.to_owned()) {
            violations.push(format!("line {number}: duplicate SHA {sha}"));
        }
        if !MOVECHECK_REFUSAL_KINDS.contains(&kind) {
            violations.push(format!("line {number}: unknown refusal kind {kind:?}"));
        }
        let proof_ok = match proof.rsplit_once(':') {
            Some((path, digits)) => !path.is_empty() && digits.parse::<u32>().is_ok_and(|n| n > 0),
            None => false,
        };
        if !proof_ok {
            violations.push(format!("line {number}: proof is not path:line"));
        }
    }
    violations
}

/// The committed movecheck refusal allowlist parses: full-length unique
/// SHAs, known refusal kinds, `path:line` proofs.
#[test]
fn movecheck_refusals_allowlist_is_consistent() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(root.join("architecture/movecheck-refusals.tsv"))
        .expect("cannot read architecture/movecheck-refusals.tsv");
    let violations = refusals_violations(&text);
    assert!(
        violations.is_empty(),
        "movecheck-refusals.tsv is inconsistent:\n{}",
        violations.join("\n")
    );
}

#[test]
fn movecheck_refusals_guard_detects_planted_violations() {
    let sha = "0123456789abcdef0123456789abcdef01234567";
    let good = format!(
        "# comment\n\n{sha}\tinline module inner attributes\ttmp/muse-jobs/v080-m1-3.md:117\n"
    );
    assert!(refusals_violations(&good).is_empty());
    assert_eq!(
        refusals_violations("only\two columns\n"),
        vec!["line 1: want sha<tab>kind<tab>proof".to_string()]
    );
    assert_eq!(
        refusals_violations("a\tb\tc\td\n"),
        vec!["line 1: want sha<tab>kind<tab>proof".to_string()]
    );
    assert_eq!(
        refusals_violations("abc123\tinline module inner attributes\tx:1\n"),
        vec!["line 1: SHA is not 40 hex digits".to_string()]
    );
    assert_eq!(
        refusals_violations(
            "g000000000000000000000000000000000000000\tinline module inner attributes\tx:1\n"
        ),
        vec!["line 1: SHA is not 40 hex digits".to_string()]
    );
    assert_eq!(
        refusals_violations(
            "A000000000000000000000000000000000000000\tinline module inner attributes\tx:1\n"
        ),
        vec!["line 1: SHA is not 40 hex digits".to_string()]
    );
    assert_eq!(
        refusals_violations(&format!("{sha}\tsomething else\tx:1\n")),
        vec!["line 1: unknown refusal kind \"something else\"".to_string()]
    );
    assert_eq!(
        refusals_violations(&format!("{sha}\tinline module inner attributes\t\n")),
        vec!["line 1: proof is not path:line".to_string()]
    );
    assert_eq!(
        refusals_violations(&format!(
            "{sha}\tinline module inner attributes\tno-colon\n"
        )),
        vec!["line 1: proof is not path:line".to_string()]
    );
    for bad in ["x:", "x:nope", "x:0", "x:1junk", "x:1:extra", ":1"] {
        assert_eq!(
            refusals_violations(&format!("{sha}\tinline module inner attributes\t{bad}\n")),
            vec!["line 1: proof is not path:line".to_string()],
            "proof {bad:?} must fail"
        );
    }
    let twice = format!(
        "{sha}\tinline module inner attributes\tx:1\n{sha}\tinline module inner attributes\tx:1\n"
    );
    assert_eq!(
        refusals_violations(&twice),
        vec![format!("line 2: duplicate SHA {sha}")]
    );
}

/// sha256 over the bytes of `architecture/movecheck-refusals.tsv` at the
/// approved epoch. Keep in sync with SPLIT_REFUSALS_PIN in
/// `.github/workflows/split-proof.yml`; removals update both pins in the
/// same commit.
const MOVECHECK_REFUSALS_EPOCH_SHA256: &str =
    "7e834f40cdd5c4b5d8080da64f6e82a959d2b818195949bc02ee13b8b4cd729f";

/// Approved allowlist size at the merged-split epoch. Immutable: rows may
/// only be removed, so the count never grows past this.
const MOVECHECK_REFUSALS_EPOCH_ROWS: usize = 22;

/// Validate the allowlist epoch: `text` hashes to `pin` and holds at most
/// `MOVECHECK_REFUSALS_EPOCH_ROWS` data rows.
fn epoch_violations(text: &str, pin: &str) -> Vec<String> {
    let mut violations = Vec::new();
    let digest = Sha256::digest(text.as_bytes());
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    if hex != pin {
        violations.push(format!(
            "allowlist differs from the pinned epoch (want {pin}, got {hex})"
        ));
    }
    let rows = refusals_data_rows(text).len();
    if rows > MOVECHECK_REFUSALS_EPOCH_ROWS {
        violations.push(format!(
            "allowlist grew to {rows} rows (epoch is {}); rows may only be removed",
            MOVECHECK_REFUSALS_EPOCH_ROWS
        ));
    }
    violations
}

/// The committed allowlist matches its pinned epoch hash and size.
#[test]
fn movecheck_refusals_epoch_is_pinned() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(root.join("architecture/movecheck-refusals.tsv"))
        .expect("cannot read architecture/movecheck-refusals.tsv");
    let violations = epoch_violations(&text, MOVECHECK_REFUSALS_EPOCH_SHA256);
    assert!(
        violations.is_empty(),
        "movecheck-refusals.tsv left its epoch:\n{}",
        violations.join("\n")
    );
}

#[test]
fn movecheck_refusals_epoch_detects_drift_and_growth() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(root.join("architecture/movecheck-refusals.tsv"))
        .expect("cannot read architecture/movecheck-refusals.tsv");
    assert_eq!(
        epoch_violations(&text, &"0".repeat(64)),
        vec![format!(
            "allowlist differs from the pinned epoch (want {}, got {})",
            "0".repeat(64),
            MOVECHECK_REFUSALS_EPOCH_SHA256
        )]
    );
    let mut grown = text.clone();
    for index in 0..3 {
        grown.push_str(&format!(
            "{index:040x}\tinline module inner attributes\ttmp/proof.md:1\n"
        ));
    }
    let grown_violations = epoch_violations(&grown, MOVECHECK_REFUSALS_EPOCH_SHA256);
    assert!(
        grown_violations
            .iter()
            .any(|v| v == "allowlist grew to 25 rows (epoch is 22); rows may only be removed"),
        "grown allowlist must report growth: {grown_violations:?}"
    );
}
