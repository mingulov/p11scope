
/// Task 7 return scope (spec §17.4): the info return evaluates
/// scope FIRST, before decoding config or cookie. Out-of-scope
/// returns — whose entries never stashed — delete any row silently
/// and count nothing, so malformed config/cookie evidence never
/// becomes an unscoped signal. In-scope refusals count once each.
#[test]
fn info_return_checks_scope_before_counting_config_or_cookie() {
    fn body_of(source: &str) -> &str {
        let start = source
            .find("pub fn p11_info_return")
            .expect("p11_info_return exists");
        let tail = &source[start..];
        let end = tail.find("\n}\n").expect("p11_info_return ends") + "\n}".len();
        &tail[..end]
    }
    fn is_code(line: &str) -> bool {
        !line.trim_start().starts_with("//")
    }
    fn contract(body: &str) -> bool {
        let lines: Vec<&str> = body.lines().collect();
        // One scope evaluation, first: ahead of both counted decodes.
        let scope = lines.iter().position(|line| {
            is_code(line) && line.trim_start() == "let in_scope = scope_auth().is_some();"
        });
        let config = lines
            .iter()
            .position(|line| is_code(line) && line.contains("USAGE_EVIDENCE_INVALID_CONFIG"));
        let cookie = lines
            .iter()
            .position(|line| is_code(line) && line.contains("USAGE_EVIDENCE_INVALID_COOKIE"));
        let (Some(scope), Some(config), Some(cookie)) = (scope, config, cookie) else {
            return false;
        };
        if !(scope < config && scope < cookie) {
            return false;
        }
        // Every usage-evidence bump sits directly under its
        // in-scope guard: out-of-scope decodes count nothing.
        for (number, line) in lines.iter().enumerate() {
            if !is_code(line) || !line.contains("bump_usage_evidence(") {
                continue;
            }
            let Some(guard) = lines[..number].iter().rfind(|above| is_code(above)) else {
                return false;
            };
            if guard.trim_start() != "if in_scope {" {
                return false;
            }
        }
        // The out-of-scope refusal is the shared pinned refusal
        // sequence, closing ahead of the unmatched count.
        let delete = lines
            .iter()
            .position(|line| is_code(line) && line.trim_start() == "if !in_scope {");
        let unmatched = lines
            .iter()
            .position(|line| is_code(line) && line.contains("INFO_EVIDENCE_UNMATCHED_RETURNS"));
        let (Some(delete), Some(unmatched)) = (delete, unmatched) else {
            return false;
        };
        if delete >= unmatched {
            return false;
        }
        let Some((statements, end)) = refusal_block_statements(&lines, delete) else {
            return false;
        };
        end < unmatched && refusal_releases_live_slot(&statements)
    }
    let source =
        std::fs::read_to_string("crates/ebpf/src/inventory_info.rs").expect("read info BPF source");
    let body = body_of(&source).to_string();
    assert!(
        contract(&body),
        "p11_info_return must evaluate scope before decoding config or cookie, \
         count only in scope, and delete silently out of scope"
    );
    // A return without the first scope evaluation must fail.
    let tail = body.replacen("    let in_scope = scope_auth().is_some();\n", "", 1);
    assert!(!contract(&tail), "a return without the first scope check");
    // A scope evaluation after the counted decodes must fail.
    let moved = body.replacen("    let in_scope = scope_auth().is_some();\n", "", 1);
    let at = moved.find("    if !in_scope {").unwrap();
    let tail = format!(
        "{}    let in_scope = scope_auth().is_some();\n{}",
        &moved[..at],
        &moved[at..]
    );
    assert!(
        !contract(&tail),
        "a scope check that runs after the counted decodes"
    );
    // An unguarded config bump must fail: out-of-scope evidence.
    let tail = body.replacen(
        "        if in_scope {\n            super::inventory::bump_usage_evidence(",
        "            super::inventory::bump_usage_evidence(",
        1,
    );
    assert!(!contract(&tail), "an unguarded config bump");
    // An out-of-scope path without the silent delete must fail.
    let delete = body.find("if !in_scope {").unwrap();
    let tail = format!(
        "{}{}",
        &body[..delete],
        body[delete..].replacen("INFO_START.remove(&key)", "REMOVED", 1)
    );
    assert!(!contract(&tail), "an out-of-scope path without the delete");
    // An out-of-scope path without the early return must fail.
    let after = &body[delete..];
    let ret = after.find("return 0;").unwrap();
    let mut tail = after.to_string();
    tail.replace_range(ret..ret + "return 0;".len(), "REMOVED;");
    assert!(
        !contract(&format!("{}{}", &body[..delete], tail)),
        "an out-of-scope path without the early return"
    );
    assert_pop_mirrors_delete(
        &contract,
        &body[..delete],
        after,
        "an out-of-scope path that deletes without releasing its live slot",
    );
    // An inverted out-of-scope refusal must fail.
    let tail = body.replacen("if !in_scope {", "if in_scope {", 1);
    assert!(!contract(&tail), "an inverted out-of-scope refusal");
}
