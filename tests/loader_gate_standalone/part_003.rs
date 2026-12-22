/// Count LLVM instructions in one named function of disassembled
/// bitcode: indented non-comment lines in its define body, excluding
/// debug intrinsics (they lower to nothing). Returns None when the
/// function is absent.
fn llvm_function_insns(disassembly: &str, name: &str) -> Option<usize> {
    let mut in_body = false;
    let mut count = 0usize;
    let mut found = false;
    let define_needle = format!("@{name}(");
    for line in disassembly.lines() {
        if !in_body {
            if line.starts_with("define ") && line.contains(&define_needle) {
                in_body = true;
                found = true;
            }
            continue;
        }
        if line == "}" {
            break;
        }
        let trimmed = line.trim_start();
        if line.len() == trimmed.len() {
            continue; // label or unindented directive
        }
        let trimmed = trimmed.trim_end();
        if trimmed.is_empty() || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.contains("@llvm.dbg.") {
            continue;
        }
        count += 1;
    }
    found.then_some(count)
}

/// F1: the loader producer selects its path before reserving.
/// `dl_debug_state_impl` holds no ring reservation across the
/// token/legacy branch: the token arm returns before any reserve, and
/// each arm reserves inside its own emitter. The old shape reserved a
/// legacy entry and leaked it on every token hit (neither submitted nor
/// discarded). This pins the source shape in CI; the compiled cfg-on
/// shape is proven by the repeatable MIR procedure in the P1 repair
/// evidence (dump the impl's MIR and show it holds no reserve call;
/// the LLVM link of that procedure failed in the toolchain), and the
/// cfg-on root enters the later verifier lane before activation.
#[test]
fn cfgon_producer_selects_path_before_reserving() {
    let source = split_sources::read("crates/ebpf/src/main.rs");
    let marker = "fn dl_debug_state_impl(ctx: ProbeContext) -> u32 {";
    let mut occurrences = source.match_indices(marker);
    let (start, _) = occurrences.next().expect("producer impl must exist");
    assert!(
        occurrences.next().is_none(),
        "producer impl marker must be unique"
    );
    let body = brace_matched_body(&source[start + marker.len() - 1..]);
    assert!(
        body.contains("loader_gate_latched_for_producer"),
        "impl must select the token path on the latch:\n{body}"
    );
    assert!(
        !body.contains("reserve_discovery"),
        "impl must hold no reservation across the branch:\n{body}"
    );
}

/// Extract one brace-matched `{...}` body, skipping line comments, block
/// comments and string literals so braces inside them cannot miscount.
/// Fails closed on char-literal braces and unterminated input: the test
/// must break loudly, never miscount silently.
fn brace_matched_body(text: &str) -> String {
    let bytes = text.as_bytes();
    assert!(
        !bytes.is_empty() && bytes[0] == b'{',
        "body must open a brace"
    );
    let mut depth = 0usize;
    let mut end = None;
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        let next = bytes.get(index + 1).copied().unwrap_or(0);
        if byte == b'/' && next == b'/' {
            while index < bytes.len() && bytes[index] != b'\n' {
                index += 1;
            }
            continue;
        }
        if byte == b'/' && next == b'*' {
            index += 2;
            while index + 1 < bytes.len() && !(bytes[index] == b'*' && bytes[index + 1] == b'/') {
                index += 1;
            }
            assert!(index + 1 < bytes.len(), "unterminated block comment");
            index += 2;
            continue;
        }
        if byte == b'"' {
            index += 1;
            while index < bytes.len() {
                if bytes[index] == b'\\' {
                    index += 2;
                    continue;
                }
                if bytes[index] == b'"' {
                    break;
                }
                index += 1;
            }
            assert!(index < bytes.len(), "unterminated string literal");
            index += 1;
            continue;
        }
        if byte == b'\'' {
            panic!("char literal in producer body: extend the matcher");
        }
        if byte == b'{' {
            depth += 1;
        } else if byte == b'}' {
            depth -= 1;
            if depth == 0 {
                end = Some(index + 1);
                break;
            }
        }
        index += 1;
    }
    let end = end.expect("producer body must close its brace");
    text[..end].to_owned()
}

/// LLVM size tripwire for the loader/image producer: disassemble the
/// gate-enabled unit bitcode, count LLVM instructions in the touched
/// BPF functions, and score the total against a stated self-baseline.
/// THIS IS A SIZE TRIPWIRE, NOT A VERIFIER BUDGET: it catches gross
/// code-size blowups in CI without a kernel. Verifier budgets for the
/// gate-1 roots are the `detailed-gate1/<root>` rows in
/// `tests/bpf-verifier-budgets.json`, measured from real kernel loads.
/// Baseline: touched total 4923 LLVM insns, measured on the v2
/// single-word protocol tree; bound 5170 = ceil(4923 x 1.05), the
/// five-percent-or-more headroom rule. History: v1 pinned 9039/9491
/// on the tree that
/// fixed the gate-1 `p11_return` stack overflow; v2 roughly halved
/// the touched set (deleted row-generation helper, simpler
/// admit/hit/ack paths), so the verifier-budget commit re-baselined
/// down to the measured v2 total. The ticket helper carries the
/// inlined cut step once per unrolled attempt and still dominates
/// the total. Do not raise this bound to quiet the test: a breach
/// means a touched function grew; shrink the growth or re-baseline
/// with a stated reason. Never re-baseline up.
fn assert_loader_producer_size_tripwire(bitcode_dir: &Path) {
    const BASELINE_TOTAL: u64 = 4923;
    const BOUND: u64 = 5170; // ceil(4923 x 1.05): the >=5% headroom rule
    // Compile-time pin: the bound keeps >=5% headroom over the baseline.
    // A breach fails the build, never the test run.
    const {
        assert!(BOUND * 100 >= BASELINE_TOTAL * 105);
    }
    let touched: &[(&str, &[&str])] = &[
        (
            "loader_gate",
            &[
                "p11_loader_gate_ack",
                "p11_loader_gate_cutover_latched",
                "p11_loader_gate_admit",
                "p11_loader_gate_note_producer_end",
                "p11_loader_gate_hit",
            ],
        ),
        (
            "image_identity",
            &[
                "p11_image_bank_select",
                "p11_image_bank_cut",
                "p11_link_task_ticket",
                "p11_image_identity_issued",
            ],
        ),
    ];
    let mut total = 0usize;
    for (unit, functions) in touched {
        let bitcode = bitcode_dir.join(format!("{unit}-loader-gate.bc"));
        let disassembly = std::process::Command::new("llvm-dis-18")
            .arg(&bitcode)
            .arg("-o")
            .arg("-")
            .output()
            .expect("disassemble loader gate bitcode");
        assert!(
            disassembly.status.success(),
            "native {unit} disassembly: {}",
            String::from_utf8_lossy(&disassembly.stderr)
        );
        let text = String::from_utf8(disassembly.stdout).expect("llvm disassembly is utf-8");
        for name in *functions {
            let count = llvm_function_insns(&text, name)
                .unwrap_or_else(|| panic!("touched BPF function {name} must be present"));
            println!("size tripwire: {unit}::{name} = {count} llvm insns");
            total += count;
        }
    }
    println!("size tripwire: touched total = {total} llvm insns, bound = {BOUND}");
    assert!(
        tripwire_scores_pass(total as u64, BOUND),
        "touched loader producer {total} llvm insns exceed the size-tripwire bound {BOUND} (baseline {BASELINE_TOTAL}); this is a size tripwire, not a verifier budget"
    );
    // Twin: the scorer must fail a grown total, so a passing probe
    // always has teeth. A lowered-bound run of this same test is the
    // live twin: it must fail on the unchanged tree.
    assert!(
        tripwire_scores_pass(BOUND, BOUND),
        "scorer passes at the bound"
    );
    assert!(
        !tripwire_scores_pass(BOUND + 1, BOUND),
        "scorer fails a grown total"
    );
}

/// Pure scorer for the size tripwire, so the twin exercises the exact
/// pass/fail boundary without bitcode.
fn tripwire_scores_pass(total: u64, bound: u64) -> bool {
    total <= bound
}

/// Pinned schedule counts: (explore name, SCHEDULES). Every pin is
/// nonzero; the driver asserts the observed count equals the pin.
const EXPLORE_PINS: &[(&str, u64)] = &[
    ("explore-pair-hit1-hit1-at-virgin", 102),
    ("explore-pair-hit1-hit1-at-armed1", 6),
    ("explore-pair-hit1-hit1-at-retired1-unacked", 6),
    ("explore-pair-hit1-hit1-at-retired1-acked", 6),
    ("explore-pair-hit1-hit1-at-burned1", 6),
    ("explore-pair-hit1-hit1-at-armed2", 6),
    ("explore-pair-hit1-hit1-at-retired2-ack1", 6),
    ("explore-pair-hit1-hit1-at-retired2-ack2", 6),
    ("explore-pair-hit1-hit1-at-burned2", 6),
    ("explore-pair-hit1-hit2-at-virgin", 102),
    ("explore-pair-hit1-hit2-at-armed1", 6),
    ("explore-pair-hit1-hit2-at-retired1-unacked", 10),
    ("explore-pair-hit1-hit2-at-retired1-acked", 21),
    ("explore-pair-hit1-hit2-at-burned1", 15),
    ("explore-pair-hit1-hit2-at-armed2", 6),
    ("explore-pair-hit1-hit2-at-retired2-ack1", 6),
    ("explore-pair-hit1-hit2-at-retired2-ack2", 6),
    ("explore-pair-hit1-hit2-at-burned2", 6),
    ("explore-pair-hit1-retire1-at-virgin", 34),
    ("explore-pair-hit1-retire1-at-armed1", 10),
    ("explore-pair-hit1-retire1-at-retired1-unacked", 6),
    ("explore-pair-hit1-retire1-at-retired1-acked", 6),
    ("explore-pair-hit1-retire1-at-burned1", 6),
    ("explore-pair-hit1-retire1-at-armed2", 6),
    ("explore-pair-hit1-retire1-at-retired2-ack1", 6),
    ("explore-pair-hit1-retire1-at-retired2-ack2", 6),
    ("explore-pair-hit1-retire1-at-burned2", 6),
    ("explore-pair-hit1-ack1-at-virgin", 21),
    ("explore-pair-hit1-ack1-at-armed1", 6),
    ("explore-pair-hit1-ack1-at-retired1-unacked", 10),
    ("explore-pair-hit1-ack1-at-retired1-acked", 21),
    ("explore-pair-hit1-ack1-at-burned1", 6),
    ("explore-pair-hit1-ack1-at-armed2", 6),
    ("explore-pair-hit1-ack1-at-retired2-ack1", 6),
    ("explore-pair-hit1-ack1-at-retired2-ack2", 6),
    ("explore-pair-hit1-ack1-at-burned2", 6),
    ("explore-pair-hit1-ustore1-at-virgin", 6),
    ("explore-pair-hit1-ustore1-at-armed1", 3),
    ("explore-pair-hit1-ustore1-at-retired1-unacked", 3),
    ("explore-pair-hit1-ustore1-at-retired1-acked", 3),
    ("explore-pair-hit1-ustore1-at-burned1", 3),
    ("explore-pair-hit1-ustore1-at-armed2", 3),
    ("explore-pair-hit1-ustore1-at-retired2-ack1", 3),
    ("explore-pair-hit1-ustore1-at-retired2-ack2", 3),
    ("explore-pair-hit1-ustore1-at-burned2", 3),
    ("explore-pair-hit2-hit1-at-virgin", 102),
    ("explore-pair-hit2-hit1-at-armed1", 6),
    ("explore-pair-hit2-hit1-at-retired1-unacked", 10),
    ("explore-pair-hit2-hit1-at-retired1-acked", 21),
    ("explore-pair-hit2-hit1-at-burned1", 15),
    ("explore-pair-hit2-hit1-at-armed2", 6),
    ("explore-pair-hit2-hit1-at-retired2-ack1", 6),
    ("explore-pair-hit2-hit1-at-retired2-ack2", 6),
    ("explore-pair-hit2-hit1-at-burned2", 6),
    ("explore-pair-hit2-hit2-at-virgin", 102),
    ("explore-pair-hit2-hit2-at-armed1", 6),
    ("explore-pair-hit2-hit2-at-retired1-unacked", 20),
    ("explore-pair-hit2-hit2-at-retired1-acked", 222),
    ("explore-pair-hit2-hit2-at-burned1", 54),
    ("explore-pair-hit2-hit2-at-armed2", 6),
    ("explore-pair-hit2-hit2-at-retired2-ack1", 6),
    ("explore-pair-hit2-hit2-at-retired2-ack2", 6),
    ("explore-pair-hit2-hit2-at-burned2", 6),
    ("explore-pair-hit2-retire1-at-virgin", 21),
    ("explore-pair-hit2-retire1-at-armed1", 13),
    ("explore-pair-hit2-retire1-at-retired1-unacked", 10),
    ("explore-pair-hit2-retire1-at-retired1-acked", 21),
    ("explore-pair-hit2-retire1-at-burned1", 15),
    ("explore-pair-hit2-retire1-at-armed2", 6),
    ("explore-pair-hit2-retire1-at-retired2-ack1", 6),
    ("explore-pair-hit2-retire1-at-retired2-ack2", 6),
    ("explore-pair-hit2-retire1-at-burned2", 6),
    ("explore-pair-hit2-ack1-at-virgin", 21),
    ("explore-pair-hit2-ack1-at-armed1", 6),
    ("explore-pair-hit2-ack1-at-retired1-unacked", 20),
    ("explore-pair-hit2-ack1-at-retired1-acked", 327),
    ("explore-pair-hit2-ack1-at-burned1", 15),
    ("explore-pair-hit2-ack1-at-armed2", 6),
    ("explore-pair-hit2-ack1-at-retired2-ack1", 6),
    ("explore-pair-hit2-ack1-at-retired2-ack2", 6),
    ("explore-pair-hit2-ack1-at-burned2", 6),
    ("explore-pair-hit2-ustore1-at-virgin", 6),
    ("explore-pair-hit2-ustore1-at-armed1", 3),
    ("explore-pair-hit2-ustore1-at-retired1-unacked", 4),
    ("explore-pair-hit2-ustore1-at-retired1-acked", 6),
    ("explore-pair-hit2-ustore1-at-burned1", 5),
    ("explore-pair-hit2-ustore1-at-armed2", 3),
    ("explore-pair-hit2-ustore1-at-retired2-ack1", 3),
    ("explore-pair-hit2-ustore1-at-retired2-ack2", 3),
    ("explore-pair-hit2-ustore1-at-burned2", 3),
    ("explore-pair-retire1-hit1-at-virgin", 34),
    ("explore-pair-retire1-hit1-at-armed1", 10),
    ("explore-pair-retire1-hit1-at-retired1-unacked", 6),
    ("explore-pair-retire1-hit1-at-retired1-acked", 6),
    ("explore-pair-retire1-hit1-at-burned1", 6),
    ("explore-pair-retire1-hit1-at-armed2", 6),
    ("explore-pair-retire1-hit1-at-retired2-ack1", 6),
    ("explore-pair-retire1-hit1-at-retired2-ack2", 6),
    ("explore-pair-retire1-hit1-at-burned2", 6),
    ("explore-pair-retire1-hit2-at-virgin", 21),
    ("explore-pair-retire1-hit2-at-armed1", 13),
    ("explore-pair-retire1-hit2-at-retired1-unacked", 10),
    ("explore-pair-retire1-hit2-at-retired1-acked", 21),
    ("explore-pair-retire1-hit2-at-burned1", 15),
    ("explore-pair-retire1-hit2-at-armed2", 6),
    ("explore-pair-retire1-hit2-at-retired2-ack1", 6),
    ("explore-pair-retire1-hit2-at-retired2-ack2", 6),
    ("explore-pair-retire1-hit2-at-burned2", 6),
    ("explore-pair-retire1-retire1-at-virgin", 6),
    ("explore-pair-retire1-retire1-at-armed1", 14),
    ("explore-pair-retire1-retire1-at-retired1-unacked", 6),
    ("explore-pair-retire1-retire1-at-retired1-acked", 6),
    ("explore-pair-retire1-retire1-at-burned1", 6),
    ("explore-pair-retire1-retire1-at-armed2", 6),
    ("explore-pair-retire1-retire1-at-retired2-ack1", 6),
    ("explore-pair-retire1-retire1-at-retired2-ack2", 6),
    ("explore-pair-retire1-retire1-at-burned2", 6),
    ("explore-pair-retire1-ack1-at-virgin", 6),
    ("explore-pair-retire1-ack1-at-armed1", 13),
    ("explore-pair-retire1-ack1-at-retired1-unacked", 10),
    ("explore-pair-retire1-ack1-at-retired1-acked", 21),
    ("explore-pair-retire1-ack1-at-burned1", 6),
    ("explore-pair-retire1-ack1-at-armed2", 6),
    ("explore-pair-retire1-ack1-at-retired2-ack1", 6),
    ("explore-pair-retire1-ack1-at-retired2-ack2", 6),
    ("explore-pair-retire1-ack1-at-burned2", 6),
    ("explore-pair-retire1-ustore1-at-virgin", 3),
    ("explore-pair-retire1-ustore1-at-armed1", 4),
    ("explore-pair-retire1-ustore1-at-retired1-unacked", 3),
    ("explore-pair-retire1-ustore1-at-retired1-acked", 3),
    ("explore-pair-retire1-ustore1-at-burned1", 3),
    ("explore-pair-retire1-ustore1-at-armed2", 3),
    ("explore-pair-retire1-ustore1-at-retired2-ack1", 3),
    ("explore-pair-retire1-ustore1-at-retired2-ack2", 3),
    ("explore-pair-retire1-ustore1-at-burned2", 3),
    ("explore-pair-ack1-hit1-at-virgin", 21),
    ("explore-pair-ack1-hit1-at-armed1", 6),
    ("explore-pair-ack1-hit1-at-retired1-unacked", 10),
    ("explore-pair-ack1-hit1-at-retired1-acked", 21),
    ("explore-pair-ack1-hit1-at-burned1", 6),
    ("explore-pair-ack1-hit1-at-armed2", 6),
    ("explore-pair-ack1-hit1-at-retired2-ack1", 6),
    ("explore-pair-ack1-hit1-at-retired2-ack2", 6),
    ("explore-pair-ack1-hit1-at-burned2", 6),
    ("explore-pair-ack1-hit2-at-virgin", 21),
    ("explore-pair-ack1-hit2-at-armed1", 6),
    ("explore-pair-ack1-hit2-at-retired1-unacked", 20),
    ("explore-pair-ack1-hit2-at-retired1-acked", 327),
    ("explore-pair-ack1-hit2-at-burned1", 15),
    ("explore-pair-ack1-hit2-at-armed2", 6),
    ("explore-pair-ack1-hit2-at-retired2-ack1", 6),
    ("explore-pair-ack1-hit2-at-retired2-ack2", 6),
    ("explore-pair-ack1-hit2-at-burned2", 6),
    ("explore-pair-ack1-retire1-at-virgin", 6),
    ("explore-pair-ack1-retire1-at-armed1", 13),
    ("explore-pair-ack1-retire1-at-retired1-unacked", 10),
    ("explore-pair-ack1-retire1-at-retired1-acked", 21),
    ("explore-pair-ack1-retire1-at-burned1", 6),
    ("explore-pair-ack1-retire1-at-armed2", 6),
    ("explore-pair-ack1-retire1-at-retired2-ack1", 6),
    ("explore-pair-ack1-retire1-at-retired2-ack2", 6),
    ("explore-pair-ack1-retire1-at-burned2", 6),
    ("explore-pair-ack1-ack1-at-virgin", 6),
    ("explore-pair-ack1-ack1-at-armed1", 6),
    ("explore-pair-ack1-ack1-at-retired1-unacked", 20),
    ("explore-pair-ack1-ack1-at-retired1-acked", 222),
    ("explore-pair-ack1-ack1-at-burned1", 6),
    ("explore-pair-ack1-ack1-at-armed2", 6),
    ("explore-pair-ack1-ack1-at-retired2-ack1", 6),
    ("explore-pair-ack1-ack1-at-retired2-ack2", 6),
    ("explore-pair-ack1-ack1-at-burned2", 6),
    ("explore-pair-ack1-ustore1-at-virgin", 3),
    ("explore-pair-ack1-ustore1-at-armed1", 3),
    ("explore-pair-ack1-ustore1-at-retired1-unacked", 4),
    ("explore-pair-ack1-ustore1-at-retired1-acked", 6),
    ("explore-pair-ack1-ustore1-at-burned1", 3),
    ("explore-pair-ack1-ustore1-at-armed2", 3),
    ("explore-pair-ack1-ustore1-at-retired2-ack1", 3),
    ("explore-pair-ack1-ustore1-at-retired2-ack2", 3),
    ("explore-pair-ack1-ustore1-at-burned2", 3),
    ("explore-pair-ustore1-hit1-at-virgin", 6),
    ("explore-pair-ustore1-hit1-at-armed1", 3),
    ("explore-pair-ustore1-hit1-at-retired1-unacked", 3),
    ("explore-pair-ustore1-hit1-at-retired1-acked", 3),
    ("explore-pair-ustore1-hit1-at-burned1", 3),
    ("explore-pair-ustore1-hit1-at-armed2", 3),
    ("explore-pair-ustore1-hit1-at-retired2-ack1", 3),
    ("explore-pair-ustore1-hit1-at-retired2-ack2", 3),
    ("explore-pair-ustore1-hit1-at-burned2", 3),
    ("explore-pair-ustore1-hit2-at-virgin", 6),
    ("explore-pair-ustore1-hit2-at-armed1", 3),
    ("explore-pair-ustore1-hit2-at-retired1-unacked", 4),
    ("explore-pair-ustore1-hit2-at-retired1-acked", 6),
    ("explore-pair-ustore1-hit2-at-burned1", 5),
    ("explore-pair-ustore1-hit2-at-armed2", 3),
    ("explore-pair-ustore1-hit2-at-retired2-ack1", 3),
    ("explore-pair-ustore1-hit2-at-retired2-ack2", 3),
    ("explore-pair-ustore1-hit2-at-burned2", 3),
    ("explore-pair-ustore1-retire1-at-virgin", 3),
    ("explore-pair-ustore1-retire1-at-armed1", 4),
    ("explore-pair-ustore1-retire1-at-retired1-unacked", 3),
    ("explore-pair-ustore1-retire1-at-retired1-acked", 3),
    ("explore-pair-ustore1-retire1-at-burned1", 3),
    ("explore-pair-ustore1-retire1-at-armed2", 3),
    ("explore-pair-ustore1-retire1-at-retired2-ack1", 3),
    ("explore-pair-ustore1-retire1-at-retired2-ack2", 3),
    ("explore-pair-ustore1-retire1-at-burned2", 3),
    ("explore-pair-ustore1-ack1-at-virgin", 3),
    ("explore-pair-ustore1-ack1-at-armed1", 3),
    ("explore-pair-ustore1-ack1-at-retired1-unacked", 4),
    ("explore-pair-ustore1-ack1-at-retired1-acked", 6),
    ("explore-pair-ustore1-ack1-at-burned1", 3),
    ("explore-pair-ustore1-ack1-at-armed2", 3),
    ("explore-pair-ustore1-ack1-at-retired2-ack1", 3),
    ("explore-pair-ustore1-ack1-at-retired2-ack2", 3),
    ("explore-pair-ustore1-ack1-at-burned2", 3),
    ("explore-pair-ustore1-ustore1-at-virgin", 2),
    ("explore-pair-ustore1-ustore1-at-armed1", 2),
    ("explore-pair-ustore1-ustore1-at-retired1-unacked", 2),
    ("explore-pair-ustore1-ustore1-at-retired1-acked", 2),
    ("explore-pair-ustore1-ustore1-at-burned1", 2),
    ("explore-pair-ustore1-ustore1-at-armed2", 2),
    ("explore-pair-ustore1-ustore1-at-retired2-ack1", 2),
    ("explore-pair-ustore1-ustore1-at-retired2-ack2", 2),
    ("explore-pair-ustore1-ustore1-at-burned2", 2),
    ("explore-triple-hit2-hit2-ack1", 5040),
    ("explore-triple-hit1-retire1-hit2", 11872),
    ("explore-triple-ack1-ack1-hit2", 756),
];

/// One parsed SCHED transcript line.
struct ExploreSched {
    id: u64,
    ops: Vec<u32>,
    path: String,
    word: u64,
    ack: u64,
    admitted: u64,
    reclaims: u64,
    retained: u64,
    refusals: u64,
    undecided: u64,
    corrupt: u64,
    verdicts: Vec<i64>,
}

fn explore_op_int(token: &str) -> u32 {
    match token {
        "hit1" | "hit2" => 0,
        "retire1" => 2,
        "ack1" => 3,
        "ustore1" => 4,
        other => panic!("unknown explore op token {other}"),
    }
}

/// Strictly parse one SCHED line; every token is consumed.
fn parse_explore_sched(line: &str, nthreads: usize) -> ExploreSched {
    // SCHED id OPS o.. PATH p FINAL word= ack= adm= rec= rtn= ref= und= cor= V v..
    let mut it = line.split_whitespace();
    let mut take = || {
        it.next()
            .unwrap_or_else(|| panic!("truncated sched: {line}"))
    };
    assert_eq!(take(), "SCHED", "sched tag: {line}");
    let id: u64 = take()
        .parse()
        .unwrap_or_else(|e| panic!("sched id in {line}: {e}"));
    assert_eq!(take(), "OPS", "sched ops tag: {line}");
    let mut ops = Vec::new();
    for _ in 0..nthreads {
        ops.push(
            take()
                .parse()
                .unwrap_or_else(|e| panic!("sched op in {line}: {e}")),
        );
    }
    assert_eq!(take(), "PATH", "sched path tag: {line}");
    let path = take().to_string();
    assert_eq!(take(), "FINAL", "sched final tag: {line}");
    let mut cells = [0u64; 8];
    for (k, cell) in ["word", "ack", "adm", "rec", "rtn", "ref", "und", "cor"]
        .iter()
        .zip(cells.iter_mut())
    {
        let tok = take();
        let (kk, vv) = tok
            .split_once('=')
            .unwrap_or_else(|| panic!("k=v cell in {line}"));
        assert_eq!(kk, *k, "cell key: {line}");
        *cell = vv
            .parse()
            .unwrap_or_else(|e| panic!("cell value in {line}: {e}"));
    }
    assert_eq!(take(), "V", "sched verdicts tag: {line}");
    let mut verdicts = Vec::new();
    for _ in 0..nthreads {
        verdicts.push(
            take()
                .parse()
                .unwrap_or_else(|e| panic!("verdict in {line}: {e}")),
        );
    }
    assert_eq!(it.next(), None, "trailing tokens: {line}");
    ExploreSched {
        id,
        ops,
        path,
        word: cells[0],
        ack: cells[1],
        admitted: cells[2],
        reclaims: cells[3],
        retained: cells[4],
        refusals: cells[5],
        undecided: cells[6],
        corrupt: cells[7],
        verdicts,
    }
}

/// Re-verify one transcript line from scratch (independent of the C leaf).
fn check_explore_sched(sched: &ExploreSched, expect_ops: &[u32], start_ack: u64) {
    assert_eq!(sched.ops, expect_ops, "transcript ops match the spec");
    for ch in sched.path.chars() {
        assert!(
            ch == 'A' || ch == 'B' || ch == 'C',
            "path char in range: {}",
            sched.path
        );
    }
    let code = sched.word as u32;
    let live: u64 = if (1..=4).contains(&code) { 1 } else { 0 };
    assert!(
        sched.admitted >= sched.reclaims,
        "i8 counts sane: adm={} rec={}",
        sched.admitted,
        sched.reclaims
    );
    assert_eq!(
        sched.admitted - sched.reclaims,
        live,
        "i8 adm-rec==live word={}",
        sched.word
    );
    assert_eq!(sched.retained, live, "i8 retained==live");
    assert_eq!(sched.undecided, 0, "leaf no undecided");
    assert_eq!(sched.corrupt, 0, "leaf no corrupt");
    let expect_ref = sched.verdicts.iter().filter(|v| **v == -1).count() as u64;
    assert_eq!(sched.refusals, expect_ref, "i7 refusals exact");
    let expect_ack = if expect_ops.contains(&4) {
        1
    } else {
        start_ack
    };
    assert_eq!(sched.ack, expect_ack, "ack cell exact");
    assert_eq!(sched.verdicts.len(), expect_ops.len());
    for (v, op) in sched.verdicts.iter().zip(expect_ops.iter()) {
        let ok = match op {
            0 | 3 => *v == 0 || *v == -1 || *v == -2,
            2 => *v == 0 || *v == -1,
            4 => *v == 0,
            other => panic!("unknown op int {other}"),
        };
        assert!(ok, "verdict {v} in op {op} codomain");
    }
}

fn explore_start_ack(start: &str, name: &str) -> u64 {
    match start {
        "virgin" | "armed1" | "retired1-unacked" => 0,
        "retired1-acked" | "burned1" | "armed2" | "retired2-ack1" => 1,
        "retired2-ack2" | "burned2" => 2,
        other => panic!("unknown explore start {other} in {name}"),
    }
}

fn drive_explore(binary: &Path, name: &str, pin: u64) {
    assert_ne!(pin, 0, "explore pin is nonzero for {name}");
    let (expect_ops, nthreads, start_ack) = if let Some(rest) = name.strip_prefix("explore-pair-") {
        // o1-o2-at-start; the start may itself contain '-'.
        let (ops, start) = rest
            .rsplit_once("-at-")
            .unwrap_or_else(|| panic!("pair -at- in {name}"));
        let (o1, o2) = ops
            .split_once('-')
            .unwrap_or_else(|| panic!("pair ops in {name}"));
        assert!(!o1.contains('-') && !o2.contains('-'), "pair shape: {name}");
        (
            vec![explore_op_int(o1), explore_op_int(o2)],
            2,
            explore_start_ack(start, name),
        )
    } else if let Some(rest) = name.strip_prefix("explore-triple-") {
        let parts: Vec<&str> = rest.split('-').collect();
        assert_eq!(parts.len(), 3, "triple shape: {name}");
        (parts.iter().map(|p| explore_op_int(p)).collect(), 3, 0)
    } else {
        panic!("explore name shape: {name}");
    };
    let run = std::process::Command::new(binary)
        .arg(name)
        .output()
        .expect("run explore");
    let stdout = String::from_utf8_lossy(&run.stdout).into_owned();
    assert!(
        run.status.success(),
        "explore {name} must pass:\n{stdout}\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(
        stdout.contains(&format!("SCENARIO {name} PASS")),
        "explore {name} must print PASS:\n{stdout}"
    );
    assert!(
        stdout.contains("ASSERT explore_op_encoding"),
        "explore {name} must pin the op encoding:\n{stdout}"
    );
    assert!(
        stdout.contains("ASSERT explore_nonempty"),
        "explore {name} must prove nonempty:\n{stdout}"
    );
    let mut schedules: Option<u64> = None;
    let mut sched_lines = 0u64;
    for line in stdout.lines() {
        if line.starts_with("SCHED ") {
            let sched = parse_explore_sched(line, nthreads);
            assert_eq!(sched.id, sched_lines, "sched ids sequential in {name}");
            check_explore_sched(&sched, &expect_ops, start_ack);
            sched_lines += 1;
        } else if let Some(n) = line.strip_prefix("SCHEDULES ") {
            assert!(schedules.is_none(), "one SCHEDULES line in {name}");
            schedules = Some(
                n.parse()
                    .unwrap_or_else(|e| panic!("schedules count in {name}: {e}")),
            );
        } else if line.starts_with("ASSERT ") || line == format!("SCENARIO {name} PASS") {
            // Evidence noise + pass line.
        } else {
            panic!("unexpected explore output line in {name}: {line}");
        }
    }
    let n = schedules.expect("SCHEDULES line present");
    assert_eq!(n, sched_lines, "schedules == transcript lines in {name}");
    assert_eq!(n, pin, "schedules == pin in {name}");
}

/// 4.3 layer 2: every pair explore from every reachable start word,
/// plus the three triples from VIRGIN, enumerates a pinned nonzero
/// schedule count, and every transcript line re-verifies.
#[test]
fn loader_gate_explore_schedules_exhaustively() {
    let (work, binary) = compile_harness("loader_gate_harness.c", "gate-hook", "explore");
    let ops = ["hit1", "hit2", "retire1", "ack1", "ustore1"];
    let starts = [
        "virgin",
        "armed1",
        "retired1-unacked",
        "retired1-acked",
        "burned1",
        "armed2",
        "retired2-ack1",
        "retired2-ack2",
        "burned2",
    ];
    let pins: std::collections::HashMap<&str, u64> = EXPLORE_PINS.iter().copied().collect();
    assert_eq!(pins.len(), 228, "one pin per explore");
    let mut names = Vec::new();
    for o1 in ops {
        for o2 in ops {
            for s in starts {
                names.push(format!("explore-pair-{o1}-{o2}-at-{s}"));
            }
        }
    }
    for t in [
        ("hit2", "hit2", "ack1"),
        ("hit1", "retire1", "hit2"),
        ("ack1", "ack1", "hit2"),
    ] {
        names.push(format!("explore-triple-{}-{}-{}", t.0, t.1, t.2));
    }
    assert_eq!(names.len(), 228);
    for name in &names {
        let pin = pins
            .get(name.as_str())
            .unwrap_or_else(|| panic!("pin for {name}"));
        drive_explore(&binary, name, *pin);
    }
    let _ = std::fs::remove_dir_all(&work);
}

/// 4.5 stress-lifecycle smoke: 200 phase-locked generations over 4
/// slots with 4 hitters looping over all slots, exact
/// per-generation counters. The full 1e6-generation cell runs
/// directly (see the lane report), not in the suite.
#[test]
fn loader_gate_stress_lifecycle_quick() {
    drive_gate(
        "stress-lifecycle-quick",
        &[
            "ASSERT stress_no_refusals",
            "ASSERT stress_admitted_all_issued",
            "ASSERT stress_lifecycle_complete",
        ],
    );
}
