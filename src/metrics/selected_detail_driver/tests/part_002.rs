
#[test]
fn selection_refusal_lines_name_endpoint_reason_and_remedy() {
    // Every refused selection reaches the operator as one plain
    // line: endpoint, named reason, aggregate-only continuation,
    // and the remedy for the shape. Single line each, always.
    let line = format_selection_refused_line("C_Sign", "endpoint_unknown", true);
    assert!(
        line.starts_with("p11scope: --select-endpoint C_Sign"),
        "names the flag and endpoint: {line}"
    );
    assert!(
        line.contains("endpoint_unknown"),
        "names the reason: {line}"
    );
    assert!(
        line.contains("aggregate-only"),
        "says the capture continues: {line}"
    );
    assert!(
        line.contains("--prearm-module"),
        "a run names its usual remedy: {line}"
    );
    assert_eq!(line.lines().count(), 1, "one line: {line}");

    let line = format_selection_refused_line("C_Sign", "endpoint_unknown", false);
    assert!(
        line.contains("--module"),
        "a profile names narrowing, not prearm: {line}"
    );
    assert!(
        !line.contains("--prearm-module"),
        "no run remedy on profile: {line}"
    );

    let line = format_selection_refused_line("C_Sign", "promotion_endpoint_ambiguous", true);
    assert!(
        line.contains("more than one"),
        "ambiguity says what matched: {line}"
    );
    assert!(line.contains("--module"), "ambiguity narrows: {line}");

    let line = format_selection_refused_line("C_Sign", "promotion_scope_unsupported", false);
    assert!(
        line.contains("--pid"),
        "scope names the one process: {line}"
    );

    let line = format_selection_refused_line("C_Sign", "broad_stopping", true);
    assert!(
        line.contains("broad_stopping") && line.contains("aggregate-only"),
        "open failures stay named and continuing: {line}"
    );

    let line = format_selection_withheld_line("C_Sign", "broad_stopping");
    assert!(
        line.starts_with("p11scope: --select-endpoint C_Sign"),
        "withheld names the endpoint: {line}"
    );
    assert!(
        line.contains("withheld") && line.contains("broad_stopping"),
        "withheld names the void: {line}"
    );
    assert!(
        line.contains("aggregate"),
        "withheld says counters continue: {line}"
    );
    assert_eq!(line.lines().count(), 1, "one line: {line}");
}
