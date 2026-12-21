
/// The live tick survives an unrelated unread cell: the capture tick
/// continues (the capture completes) with the typed gap, and the LOST
/// line still reports exact loss. A strict loss read failed this
/// snapshot closure and `capture_tick_with` propagated the abort.
#[test]
fn live_trace_tick_continues_past_an_unrelated_unread_cell() {
    use crate::metrics::{KernelEvidence, LEGACY_UNKNOWN_ABI_REFUSALS};
    use crate::plan::AttachPlan;
    type LossTickContext = (AttachPlan, u64, Vec<u8>, bool, Option<Vec<u8>>);
    let plan = AttachPlan::from_slots(vec![]);
    let mut state = crate::semantics::State::new(&plan);
    let mut tracker =
        crate::process::Tracker::for_producer(crate::events::EventsDomain::test_standin(1), 16);
    let mut malformed = 0u64;
    let mut scheduling = SchedulingAccumulator::default();
    let mut consumers = CaptureConsumers {
        state: &mut state,
        tracker: &mut tracker,
        tracer: None,
        malformed_records: &mut malformed,
        scheduling: &mut scheduling,
        stop_quiescence: Default::default(),
    };
    let mut context: LossTickContext = (AttachPlan::from_slots(vec![]), 5, Vec::new(), true, None);
    let tick = capture_tick_with(
        &mut context,
        &mut consumers,
        |context: &mut LossTickContext, _| Ok((false, false, &context.0)),
        |_| Ok(None),
        |_, _| Ok(None),
        |context, _| {
            report_trace_loss_with(
                || {
                    Ok(KernelEvidence {
                        ring_loss: 7,
                        unknown_cells: LEGACY_UNKNOWN_ABI_REFUSALS,
                        ..KernelEvidence::default()
                    })
                },
                &mut context.1,
                &mut context.2,
                &mut context.3,
                &mut context.4,
            )
            .map_err(ObserverFatal::lift_test)
        },
        |_| Ok(()),
    )
    .expect("an unrelated unread cell must not abort the tick");
    assert!(
        matches!(tick, CaptureTick::Continue { snapshot, .. }
                if snapshot == LEGACY_UNKNOWN_ABI_REFUSALS),
        "the tick continues with the typed gap: {tick:?}"
    );
    assert_eq!(context.1, 7);
    assert_eq!(context.2, b"LOST 7 events\n");
}

fn assert_loss_report_gaps_routing(body: &str) -> Result<(), String> {
    if body.contains("lost_events(session)?") {
        return Err("report_trace_loss must not take the strict loss read".into());
    }
    for marker in [
        "report_trace_loss_with(",
        "kernel_evidence_with_gaps(session)",
        "out_file,\n    )?;\n    Ok(())",
    ] {
        if !body.contains(marker) {
            return Err(format!("report_trace_loss must route through {marker}"));
        }
    }
    Ok(())
}

#[test]
fn trace_loss_report_reads_through_the_gaps_variant() {
    // Wiring pin with mutation controls: the production loss report
    // must read through the per-cell gaps variant, never the strict
    // abort-on-any-cell read. (A live Session cannot fail one map
    // cell on demand, so behavior below this routing is pinned
    // through the injectable report above.)
    let body = crate::test_support::split_sources::item_body("src/run.rs", "fn report_trace_loss");
    assert_loss_report_gaps_routing(body).unwrap();
    for (original, replacement, role) in [
        (
            "|| metrics::kernel_evidence_with_gaps(session),",
            "|| metrics::kernel_evidence(session),",
            "kernel_evidence_with_gaps(session)",
        ),
        (
            "report_trace_loss_with(",
            "lost_events(",
            "report_trace_loss_with(",
        ),
        (
            "|| metrics::kernel_evidence_with_gaps(session),",
            "|| metrics::lost_events(session)?,",
            "strict loss read",
        ),
        (
            "out_file,\n    )?;\n    Ok(())",
            "out_file,\n    ).ok(());\n    Ok(())",
            ")?;\n    Ok(())",
        ),
    ] {
        let mutant = body.replacen(original, replacement, 1);
        assert_ne!(mutant, body, "{role} mutation changes production source");
        let error = assert_loss_report_gaps_routing(&mutant).unwrap_err();
        assert!(error.contains(role), "{role}: {error}");
    }
}

/// Non-comment lines of one item body: the full-line `//` filter the
/// old whole-closure counts used, so per-item line counts sum to the
/// old total.
fn code_lines(body: &str) -> Vec<&str> {
    body.lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect()
}

/// Source span of the nested `marker` fn inside one item body: from
/// the marker line through its balanced closing brace. String-,
/// char- and comment-aware, so braces in literals never corrupt the
/// span; fails closed unless the span ends on a `}` line at the
/// marker's own indent.
fn nested_fn_body<'a>(body: &'a str, marker: &str) -> &'a str {
    let start = body
        .find(marker)
        .unwrap_or_else(|| panic!("{marker} moved"));
    let line_start = body[..start].rfind('\n').map_or(0, |at| at + 1);
    let indent: String = body[line_start..start]
        .chars()
        .take_while(|c| *c == ' ')
        .collect();
    let bytes = body.as_bytes();
    let mut i = start + marker.len();
    while bytes[i] != b'{' {
        i += 1;
    }
    let mut depth = 0usize;
    let mut end = 0usize;
    let mut s = i;
    while s < bytes.len() {
        match bytes[s] {
            b'"' => {
                s += 1;
                while bytes[s] != b'"' {
                    s += 1 + usize::from(bytes[s] == b'\\');
                }
                s += 1;
            }
            // A quote opens a char literal only in the exact
            // `'x'`/`'\..'` shapes: lifetimes never qualify.
            b'\'' if is_char_quote(bytes, s) => {
                s += 1;
                while bytes[s] != b'\'' {
                    s += 1 + usize::from(bytes[s] == b'\\');
                }
                s += 1;
            }
            b'/' if bytes.get(s + 1) == Some(&b'/') => {
                while s < bytes.len() && bytes[s] != b'\n' {
                    s += 1;
                }
            }
            b'/' if bytes.get(s + 1) == Some(&b'*') => {
                s += 2;
                while !(bytes[s] == b'*' && bytes.get(s + 1) == Some(&b'/')) {
                    s += 1;
                }
                s += 2;
            }
            b'{' => {
                depth += 1;
                s += 1;
            }
            b'}' => {
                depth -= 1;
                s += 1;
                if depth == 0 {
                    end = s;
                    break;
                }
            }
            _ => {
                s += 1;
            }
        }
    }
    assert!(end > 0, "{marker} never closes");
    let span = &body[line_start..end];
    let closing = span.rsplit('\n').next().unwrap_or("");
    assert_eq!(
        closing,
        format!("{indent}}}"),
        "{marker} must end on its own indent"
    );
    span
}

/// True when the quote at `s` opens a char literal (`'x'` or an
/// escape): lifetimes (`'a`, `'static`) never qualify.
fn is_char_quote(bytes: &[u8], s: usize) -> bool {
    bytes.get(s + 2) == Some(&b'\'')
        || bytes.get(s + 1) == Some(&b'\\') && bytes.get(s + 3) == Some(&b'\'')
}

/// Concatenated run reads are deny-by-default: a test may read the
/// whole run closure only through the absence/count helpers, the
/// order-pin reader, or item readers. This check fails on any direct
/// run-root read call anywhere in the tree.
#[test]
fn run_closure_source_reads_locate_only_through_items() {
    run_read_audit::run();
}
