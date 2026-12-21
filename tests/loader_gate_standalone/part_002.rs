
/// The gate unit lowers to BPF bitcode warning-free under the exact BPF
/// object flags, so the host-only unit can never rot. Host-only; emits
/// LLVM bitcode to a temp dir, no BPF load, no attach. It then scores
/// the touched-function LLVM size against the stated tripwire bound.
#[test]
fn loader_gate_unit_compiles_to_bpf_bitcode() {
    let manifest = env!("CARGO_MANIFEST_DIR");
    let temporary = tempfile::tempdir().expect("loader gate modes directory");
    let target = if cfg!(target_endian = "big") {
        "bpfeb"
    } else {
        "bpfel"
    };
    let prefix = format!("-ffile-prefix-map={manifest}=/p11scope");
    for unit in ["loader_gate", "task_owner", "image_identity"] {
        let output_name = format!("{unit}-loader-gate.bc");
        let output_path = temporary.path().join(&output_name);
        let source = format!("{manifest}/crates/ebpf/native/{unit}.c");
        let output = std::process::Command::new("clang-18")
            .current_dir(temporary.path())
            .args([
                "-target",
                target,
                "-O2",
                "-g",
                "-gno-record-gcc-switches",
                "-fdebug-compilation-dir=/p11scope/native",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-emit-llvm",
                "-c",
            ])
            .arg(&prefix)
            .arg(&source)
            .arg("-DP11SCOPE_LOADER_GATE")
            .arg("-I")
            .arg(format!("{manifest}/crates/ebpf/native"))
            .arg("-o")
            .arg(&output_name)
            .output()
            .expect("compile loader gate unit");
        assert!(
            output.status.success(),
            "native {unit} gate compile: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output_path.exists(), "native {unit} gate bitcode emitted");
    }
    // The same units compile without the gate define: the gate-off
    // production flavors must never rot behind the new guarded code.
    for unit in ["loader_gate", "task_owner", "image_identity"] {
        let output_name = format!("{unit}-loader-gate-off.bc");
        let output_path = temporary.path().join(&output_name);
        let source = format!("{manifest}/crates/ebpf/native/{unit}.c");
        let output = std::process::Command::new("clang-18")
            .current_dir(temporary.path())
            .args([
                "-target",
                target,
                "-O2",
                "-g",
                "-gno-record-gcc-switches",
                "-fdebug-compilation-dir=/p11scope/native",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-emit-llvm",
                "-c",
            ])
            .arg(&prefix)
            .arg(&source)
            .arg("-I")
            .arg(format!("{manifest}/crates/ebpf/native"))
            .arg("-o")
            .arg(&output_name)
            .output()
            .expect("compile loader gate unit without the define");
        assert!(
            output.status.success(),
            "native {unit} gate-off compile: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output_path.exists(),
            "native {unit} gate-off bitcode emitted"
        );
    }
    assert_loader_producer_size_tripwire(temporary.path());
}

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
    let manifest = env!("CARGO_MANIFEST_DIR");
    let source = std::fs::read_to_string(format!("{manifest}/crates/ebpf/src/main.rs"))
        .expect("BPF producer source must exist");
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
/// Baseline: touched total 9039 LLVM insns, measured on the tree that
/// fixed the gate-1 `p11_return` stack overflow (link frame 112 down to
/// 64 or below with the select and cut leaves inlined, so the return
/// path fits 512 with the link as its deepest frame); bound 9491 =
/// ceil(9039 x 1.05), the >=5% headroom rule. The ticket helper carries
/// the inlined cut step once per unrolled attempt, which is why the
/// baseline sits above the pre-fix sum. Do not raise this bound to
/// quiet the test: a breach means a touched function grew; shrink the
/// growth or re-baseline with a stated reason.
fn assert_loader_producer_size_tripwire(bitcode_dir: &Path) {
    const BASELINE_TOTAL: u64 = 9039;
    const BOUND: u64 = 9491; // ceil(9039 x 1.05): the >=5% headroom rule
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
                "p11_loader_gate_row_generation",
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
