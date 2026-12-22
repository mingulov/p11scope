
#[test]
fn selection_transport_never_carries_name_bytes() {
    let common = split_sources::read("crates/ebpf-common/src/lib.rs");
    let source = read("crates/ebpf/src/main.rs");
    let owner = read("crates/ebpf/native/task_owner.c");
    assert_discovery_owner_seam(&source, &owner).unwrap();
    for marker in [
        "pub return_rv: u64",
        "pub request_flags: u64",
        "pub binding_id: u64",
        "DISCOVERY_VERSION_V3_2",
        "record.binding_id != 0",
    ] {
        assert!(
            common.contains(marker),
            "selection transport misses {marker}"
        );
    }
    let entry = between(
        &source,
        "pub fn interface_entry(ctx: ProbeContext)",
        "#[uretprobe]\npub fn interface_return",
    );
    for marker in [
        "classify_selection_name",
        "classify_selection_version",
        "arg_u64(&ctx, 3, layout)",
        "insert_selection_state",
    ] {
        assert!(entry.contains(marker), "selection entry misses {marker}");
    }
    let gate = entry
        .find("scope_auth()")
        .expect("selection entry must gate before reading arguments");
    let first_arg = entry
        .find("arg_u64(&ctx")
        .expect("selection entry must retain only classified scalar arguments");
    assert!(
        gate < first_arg,
        "selection scope must precede argument reads"
    );
    let aggregate = entry
        .find("FLAG_POLICY_AGGREGATE")
        .expect("selection entry must gate aggregate policy");
    assert!(
        aggregate < first_arg,
        "aggregate policy must precede argument reads"
    );
    let discovery_initializer = between(
        &source,
        "// DISCOVERY_INITIALIZER_BEGIN",
        "// DISCOVERY_INITIALIZER_END",
    );
    assert_eq!(
        discovery_initializer
            .matches("core::ptr::write_volatile(words.add(")
            .count(),
        115,
        "the record initializer must use exactly 115 ordered stores"
    );
    assert!(!entry.contains("arg3:"));
    assert!(entry.contains("arg0: pp_interface"));
    assert!(entry.contains("arg1: selection_request_word"));
    assert!(entry.contains("arg2: flags"));
    assert!(!entry.contains("bpf_probe_read_user_str"));
    assert!(!entry.contains("name_ptr"));
    let returned = between(
        &source,
        "pub fn interface_return(ctx: RetProbeContext)",
        "fn loader_cookie_of",
    );
    for marker in ["take_selection_state", "return_rv", "binding_id"] {
        assert!(
            returned.contains(marker),
            "selection return misses {marker}"
        );
    }
    assert!(returned.contains("classify_indirect_interface"));
    assert!(returned.contains("if rv != 0"));
    let unscoped_cleanup = returned
        .find("take_selection_state(&ctx, false)")
        .expect("out-of-scope return must remove owned selection state");
    let abi_cleanup = returned
        .find("discard_export_state(&key)")
        .expect("unknown-ABI return must remove owned selection state");
    let aggregate = returned
        .find("FLAG_POLICY_AGGREGATE")
        .expect("selection return must gate aggregate policy");
    let accepted_take = returned
        .find("let Some((key, state)) = take_selection_state(&ctx, scope.is_some())")
        .expect("accepted selection return must take its paired state");
    assert!(unscoped_cleanup < abi_cleanup && abi_cleanup < aggregate);
    assert!(aggregate < accepted_take);
    let aggregate_gate = &returned[aggregate..accepted_take];
    assert!(aggregate_gate.contains("return 0;"));
    assert!(!aggregate_gate.contains("classify_indirect_interface"));
    assert!(!aggregate_gate.contains("bpf_probe_read_user"));
    assert!(!aggregate_gate.contains("take_selection_state"));
    assert!(returned.contains("let scope = scope_auth();"));
    assert!(returned.contains("take_selection_state(&ctx, scope.is_some())"));
    assert!(returned.contains("let Some(scope) = scope else"));
    let nonzero = between(returned, "if rv != 0 {", "    } else {");
    assert!(!nonzero.contains("classify_indirect_interface"));
    assert!(!nonzero.contains("bpf_probe_read_user"));
    assert!(returned.contains("pause_eligible: rv == 0"));
    let insertion = between(
        &source,
        "fn insert_selection_state(",
        "fn take_selection_state(",
    );
    assert!(insertion.contains("BPF_NOEXIST"));
    assert!(insertion.contains("owned_discovery_insert(&key, &state"));
    assert!(insertion.contains("DISCOVERY_COUNTER_EXPORT_STATE_FAILURES"));
    let take = between(
        &source,
        "fn take_selection_state(",
        "#[uprobe]\npub fn function_list_entry",
    );
    assert!(take.contains("owned_discovery_get(&key, false)"));
    assert!(take.contains("owned_discovery_remove(&key, state_present)"));
    let unindexed_collision = owner.replacen(
        "            bookkeeping(ctl, OWNER_DIRECTORY_MISMATCH);\n        release_empty(ctl, owner);",
        "            count(&ctl->admission_failures);\n        release_empty(ctl, owner);",
        1,
    );
    assert_ne!(
        owner, unindexed_collision,
        "unindexed collision poison mutation must apply"
    );
    assert!(
        assert_discovery_owner_seam(&source, &unindexed_collision).is_err(),
        "an unindexed numeric collision must still poison the owner"
    );
    let detail_only = owner.replacen(
        "poison(ctl, OWNER_BOOKKEEPING_FAILED | detail);",
        "poison(ctl, detail);",
        1,
    );
    assert_ne!(owner, detail_only, "bookkeeping mutation must apply");
    assert!(
        assert_discovery_owner_seam(&source, &detail_only).is_err(),
        "a bookkeeping sub-reason must never replace OWNER_BOOKKEEPING_FAILED"
    );
    let indirect = between(
        &source,
        "fn classify_indirect_interface(",
        "#[inline(never)]\nfn emit_export(",
    );
    assert!(indirect.contains("read_word(address, layout)"));
    assert!(indirect.contains("classify_direct_interface"));
    let selection_key = between(
        &source,
        "fn selection_state_key<",
        "fn classify_selection_name(",
    );
    assert_eq!(selection_key.matches("bpf_get_attach_cookie").count(), 1);
    assert!(selection_key.contains("attach_cookie != 0"));
    assert!(!selection_key.contains("as u32"));
    assert!(!selection_key.contains(">>"));
    assert!(!selection_key.contains("&="));
    let assert_state_key_domains = |candidate: &str| {
        assert_eq!(candidate.matches("domain: STATE_DOMAIN_EXPORT").count(), 3);
        assert_eq!(
            candidate.matches("domain: STATE_DOMAIN_SELECTION").count(),
            1
        );
    };
    assert_state_key_domains(&source);
    let missing_selection_domain = source.replacen("domain: STATE_DOMAIN_SELECTION,", "", 1);
    assert!(
        std::panic::catch_unwind(|| assert_state_key_domains(&missing_selection_domain)).is_err()
    );
    let wrong_selection_domain = source.replacen(
        "domain: STATE_DOMAIN_SELECTION",
        "domain: STATE_DOMAIN_EXPORT",
        1,
    );
    assert!(
        std::panic::catch_unwind(|| assert_state_key_domains(&wrong_selection_domain)).is_err()
    );
    let request_name = between(
        &source,
        "fn classify_selection_name(",
        "fn classify_selection_version(",
    );
    let request_version = between(
        &source,
        "fn classify_selection_version(",
        "fn selection_request_word(",
    );
    assert!(request_name.contains("DISCOVERY_COUNTER_EXPORT_BOUNDED_READ_FAILURES"));
    assert!(request_version.contains("DISCOVERY_COUNTER_EXPORT_BOUNDED_READ_FAILURES"));
    let emitter = between(
        &source,
        "fn emit_export(payload: &ExportPayload",
        "#[inline(always)]\nfn classify_export",
    );
    assert_eq!(
        emitter.matches("while pointer_index < 104").count(),
        1,
        "export emission must have one bounded table walker"
    );
    for path in ["src/metrics.rs", "src/trace.rs", "src/output.rs"] {
        let consumer = read(path);
        assert!(!consumer.contains("request_flags"));
        assert!(!consumer.contains("binding_id"));
    }
}

#[test]
fn image_identity_native_core_fixture_is_independent() {
    run_native_python_suite(
        "tests/python/test_image_identity_core.py",
        "IdentityCoreTests",
    );
}

#[test]
fn image_identity_native_control_refuses_invalid_and_exhausted_tickets() {
    let directory = tempfile::tempdir().expect("temporary native identity test");
    let binary = directory.path().join("helper-tests");
    let compile = Command::new("clang-18")
        .args([
            "-O2",
            "-g",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wno-unknown-attributes",
            "-I",
            "crates/ebpf/native",
            "tests/fixtures/image-identity/helper_tests.c",
            "-o",
        ])
        .arg(&binary)
        .output()
        .expect("execute clang-18 for native identity regression");
    assert!(
        compile.status.success(),
        "native compile failed: {}",
        String::from_utf8_lossy(&compile.stderr)
    );
    let run = Command::new(binary)
        .output()
        .expect("execute native identity regression");
    assert!(
        run.status.success(),
        "native identity regression failed: {}",
        String::from_utf8_lossy(&run.stderr)
    );
}

/// Regression (first host load, 7.0): an unflavored partial `task_struct`
/// in the instance unit was conflated after bitcode linking with
/// image_identity.h's shape, so CO-RE resolved `current->mm` to another
/// field and every own-mm mutation counted as remote. Every kernel shape the
/// instance unit defines must carry its own CO-RE flavor.
#[test]
fn instance_epoch_kernel_shapes_are_flavored_apart_from_other_units() {
    let source = read("crates/ebpf/native/instance_epoch.c");
    let mut shapes = 0;
    for line in source.lines() {
        let Some(rest) = line.strip_prefix("struct ") else {
            continue;
        };
        let Some(name) = rest.strip_suffix(" {") else {
            continue;
        };
        shapes += 1;
        assert!(
            name.ends_with("___p11inst"),
            "instance_epoch.c defines unflavored kernel shape struct {name}"
        );
    }
    assert_eq!(
        shapes, 6,
        "the six CO-RE shapes moved; review this contract"
    );
    assert!(source.contains("\nstruct task_struct; /* "));
    assert!(
        !source.contains("signal_struct___p11inst"),
        "ownership is a single mm_users read: no signal shape may return"
    );
    // The borrower exclusion is the flags field: kthread_use_mm sets
    // task->mm without an mm_users reference, so the task shape must
    // carry flags and the hook must consult PF_KTHREAD before localizing.
    assert!(
        source.contains("unsigned int flags;"),
        "the task CO-RE shape must carry flags for the borrower exclusion"
    );
    assert!(
        source.contains("INST_PF_KTHREAD"),
        "the hook must exclude PF_KTHREAD borrowers before localizing"
    );
    // PF_KTHREAD is kernel ABI (sched.h bit 21): pin the literal so a
    // typo cannot silently disable the exclusion on live kernels.
    assert!(
        read("crates/ebpf/native/instance_epoch.h").contains("0x00200000"),
        "INST_PF_KTHREAD must be the sched.h PF_KTHREAD bit"
    );
}

#[test]
fn stagea_hook_census_accepts_exact_kernel_names_and_refuses_collisions() {
    let source = read("scripts/bench-stagea-overhead.sh");
    let script = between(
        &source,
        "# STAGEA_HOOK_CENSUS_BEGIN\n",
        "# STAGEA_HOOK_CENSUS_END",
    );
    let directory = tempfile::tempdir().unwrap();
    let programs = directory.path().join("programs.json");
    let links = directory.path().join("links.json");
    let names = [
        "p11_inst_vma_map",
        "p11_inst_vma_unmap",
        "p11_inst_vma_copy",
        "p11_image_exec_release",
    ];
    let good: Vec<_> = names
        .iter()
        .enumerate()
        .map(|(index, name)| {
            serde_json::json!({
                "id":index + 1, "name":&name[..15], "run_time_ns":10, "run_cnt":1
            })
        })
        .collect();
    let good_links: Vec<_> = (0..4)
        .map(|index| serde_json::json!({"id":index + 100,"prog_id":index + 1,"type":"tracing"}))
        .collect();
    fs::write(&programs, serde_json::to_vec(&good).unwrap()).unwrap();
    fs::write(&links, serde_json::to_vec(&good_links).unwrap()).unwrap();
    let run = |mode: &str| {
        Command::new("python3")
            .args(["-I", "-c", script])
            .arg(&programs)
            .arg(&links)
            .arg(mode)
            .output()
            .unwrap()
    };
    for (mode, expected) in [("programs", "4"), ("links", "4"), ("stats", "40 4")] {
        let output = run(mode);
        assert!(output.status.success());
        assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), expected);
    }
    // Each variant slot swaps only its own program: all four complete
    // sets validate identically, while a set naming both variants of
    // either slot is refused.
    for names in [
        [
            "p11_inst_vma_map",
            "p11_inst_vma_unmap",
            "p11_inst_vma_copy",
            "p11_image_mmap_release",
        ],
        [
            "p11_inst_vma_map",
            "p11_inst_vma_unmap",
            "p11_inst_vma_retcopy",
            "p11_image_exec_release",
        ],
        [
            "p11_inst_vma_map",
            "p11_inst_vma_unmap",
            "p11_inst_vma_retcopy",
            "p11_image_mmap_release",
        ],
    ] {
        let set_good: Vec<_> = names
            .iter()
            .enumerate()
            .map(|(index, name)| {
                serde_json::json!({
                    "id":index + 1, "name":&name[..15], "run_time_ns":10, "run_cnt":1
                })
            })
            .collect();
        fs::write(&programs, serde_json::to_vec(&set_good).unwrap()).unwrap();
        for (mode, expected) in [("programs", "4"), ("links", "4"), ("stats", "40 4")] {
            let output = run(mode);
            assert!(
                output.status.success(),
                "hook set {names:?} was refused in {mode} mode"
            );
            assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), expected);
        }
        let mut mixed = set_good.clone();
        mixed.push(serde_json::json!({"id":5, "name":names[3], "run_time_ns":10, "run_cnt":1}));
        mixed[3]["name"] = if names[3] == "p11_image_mmap_release" {
            serde_json::json!("p11_image_exec_release")
        } else {
            serde_json::json!("p11_image_mmap_release")
        };
        fs::write(&programs, serde_json::to_vec(&mixed).unwrap()).unwrap();
        assert!(
            !run("programs").status.success(),
            "mixed exec-release hook set was accepted"
        );
        let mut mixed_copy = set_good.clone();
        mixed_copy
            .push(serde_json::json!({"id":5, "name":names[2], "run_time_ns":10, "run_cnt":1}));
        mixed_copy[2]["name"] = if names[2] == "p11_inst_vma_retcopy" {
            serde_json::json!("p11_inst_vma_copy")
        } else {
            serde_json::json!("p11_inst_vma_retcopy")
        };
        fs::write(&programs, serde_json::to_vec(&mixed_copy).unwrap()).unwrap();
        assert!(
            !run("programs").status.success(),
            "mixed copy_vma hook set was accepted"
        );
    }
    fs::write(&programs, serde_json::to_vec(&good).unwrap()).unwrap();
    for case in 0..2 {
        let mut bad = good_links.clone();
        if case == 0 {
            // Keep the total four while omitting the required exec hook.
            bad[3]["prog_id"] = serde_json::json!(1);
        } else {
            bad[3]["type"] = serde_json::json!("raw_tracepoint");
        }
        fs::write(&links, serde_json::to_vec(&bad).unwrap()).unwrap();
        assert!(
            !run("links").status.success(),
            "hook link census case {case} was accepted"
        );
    }
    fs::write(&links, serde_json::to_vec(&good_links).unwrap()).unwrap();
    for case in 0..4 {
        let mut bad = good.clone();
        match case {
            0 => {
                bad.pop();
            }
            1 => {
                let mut duplicate = good[3].clone();
                duplicate["id"] = serde_json::json!(99);
                bad.push(duplicate);
            }
            2 => {
                bad[3]["name"] = serde_json::json!("p11_image_exec_collision");
            }
            _ => {
                bad[3].as_object_mut().unwrap().remove("run_time_ns");
            }
        }
        fs::write(&programs, serde_json::to_vec(&bad).unwrap()).unwrap();
        assert!(
            !run("stats").status.success(),
            "hook census case {case} was accepted"
        );
    }
}

#[test]
fn image_query_iterator_uses_seq_write_with_the_binary_row_abi() {
    let directory = tempfile::tempdir().expect("temporary image iterator ABI contract");
    let object = directory.path().join("p11scope-ebpf");
    fs::write(&object, p11scope::EBPF_OBJECT).expect("write actual embedded BPF object");
    let output = Command::new("python3")
        .args([
            "-I",
            "-c",
            r#"
from pathlib import Path
import struct, sys
sys.path.insert(0, str(Path('scripts').resolve()))
from _loader import load_path
checker = load_path(Path('scripts/check-bpf-map-defs.py'), 'image_query_abi_checker')

def verify(data):
    elf = checker.Elf(data)
    symbols = [symbol for symbol in elf.symbols if symbol[0] == 'p11_image_query']
    assert len(symbols) == 1, 'missing/duplicate image query program'
    symbol = symbols[0]
    assert symbol[3] == elf.indices['iter/task'], 'image query must be a task iterator'
    row, body = elf.sections['iter/task']
    insns = [struct.unpack_from('<BBhi', body, at)
             for at in range(symbol[4], symbol[4] + symbol[5], 8)]
    helpers = {immediate for op, reg, _, immediate in insns if (op, reg) == (0x85, 0)}
    # Linux UAPI: lookup1, ktime5, seq_write127, task_storage_get156.
    # seq_printf126 has five arguments and cannot write this binary row ABI.
    assert 126 not in helpers, 'binary row must never call seq_printf126'
    assert helpers == {1, 5, 127, 156}, f'unexpected iterator helper ABI: {helpers}'
    writes = [index for index, insn in enumerate(insns) if insn == (0x85, 0, 0, 127)]
    assert writes, 'missing actual seq_write127 call'
    first_call = next(index for index, insn in enumerate(insns) if insn[0] == 0x85)
    saved_context = {reg & 15 for op, reg, offset, immediate in insns[:first_call]
                     if op == 0xbf and reg >> 4 == 1 and 6 <= reg & 15 <= 9
                     and offset == immediate == 0}
    assert saved_context, 'missing saved iterator context in prologue'
    for at in writes:
        # Pin the emitted three arguments: meta->seq, own-stack row, size40.
        # This lowering contract supplements the actual kernel verifier gate.
        assert at >= 5, 'truncated writer argument window'
        meta, seq, stack, row_address, length = insns[at - 5:at]
        assert (meta[0] == 0x79 and meta[1] & 15 == 1
                and meta[1] >> 4 in saved_context and meta[2:] == (0, 0)
                and seq == (0x79, 0x11, 0, 0)
                and stack == (0xbf, 0xa2, 0, 0)
                and row_address[:3] == (0x07, 2, 0)
                and -512 <= row_address[3] <= -40 and row_address[3] % 8 == 0
                and length == (0xb7, 3, 0, 40)
                ), 'seq_write requires seq pointer, aligned stack row and exact40-byte length'
    return row[4] + symbol[4], writes

data = Path(sys.argv[1]).read_bytes()
base, writes = verify(data)
for at, field, value in [(writes[0], 4, 126), (writes[0] - 1, 4, 41),
                          (writes[0] - 3, 1, 0x62)]:
    bad = bytearray(data)
    struct.pack_into('<i' if field == 4 else '<B', bad, base + at * 8 + field, value)
    try: verify(bad)
    except AssertionError: pass
    else: raise AssertionError('wrong compiled writer ABI accepted')
print('actual seq_write127 binary row ABI passes; three mutations refuse')
"#,
        ])
        .arg(&object)
        .output()
        .expect("inspect actual task iterator writer helper ABI");
    assert!(
        output.status.success(),
        "compiled image writer contract failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn image_query_iterator_retains_one_checked_callback_task() {
    let directory = tempfile::tempdir().expect("temporary image iterator task contract");
    let object = directory.path().join("p11scope-ebpf");
    fs::write(&object, p11scope::EBPF_OBJECT).expect("write actual embedded BPF object");
    let output = Command::new("python3")
        .args([
            "-I",
            "-c",
            r#"
from pathlib import Path
import struct, sys
sys.path.insert(0, str(Path('scripts').resolve()))
from _loader import load_path
checker = load_path(Path('scripts/check-bpf-map-defs.py'), 'image_query_task_checker')

def verify(data):
    elf = checker.Elf(data)
    symbols = [s for s in elf.symbols if s[0] == 'p11_image_query']
    assert len(symbols) == 1, 'missing/duplicate image query program'
    symbol = symbols[0]
    row, body = elf.sections['iter/task']
    assert symbol[3] == elf.indices['iter/task'], 'wrong query section'
    insns = [struct.unpack_from('<BBhi', body, at)
             for at in range(symbol[4], symbol[4] + symbol[5], 8)]
    first_call = next(i for i, insn in enumerate(insns) if insn[0] == 0x85)
    contexts = {reg & 15 for op, reg, offset, immediate in insns[:first_call]
                if op == 0xbf and reg >> 4 == 1 and 6 <= reg & 15 <= 9
                and offset == immediate == 0}
    loads = [i for i, (op, reg, offset, immediate) in enumerate(insns)
             if op == 0x79 and reg >> 4 in contexts and offset == 8 and immediate == 0]
    assert len(loads) == 1, f'callback task must be loaded once, saw {len(loads)}'
    load = loads[0]
    guard = load + 1
    op, reg, offset, immediate = insns[guard]
    assert (op in (0x15, 0x55) and reg == insns[load][1] & 15
            and immediate == 0), 'callback task needs its own zero check'
    start = guard + 1 if op == 0x15 else guard + 1 + offset
    calls = [i for i, insn in enumerate(insns) if insn == (0x85, 0, 0, 156)]
    assert len(calls) == 2 and start <= calls[0], 'missing two selected-task storage reads'
    end = next(i for i in range(calls[-1] + 1, len(insns))
               if insns[i] == (0x85, 0, 0, 127))
    # A bounded LLVM lowering guard, not a verifier: follow the retained task
    # through moves/own-stack spills along the selected task's read window.
    aliases, spills, reads = {insns[load][1] & 15}, set(), []
    for i in range(start, end):
        op, reg, offset, immediate = insns[i]
        dst, src = reg & 15, reg >> 4
        if op == 0x85:
            if i in calls:
                assert 2 in aliases, 'storage read lost the checked callback task'
            aliases -= set(range(6))
        elif op == 0xbf:
            aliases.discard(dst)
            if src in aliases: aliases.add(dst)
        elif op == 0x7b and dst == 10:
            spills.discard(offset)
            if src in aliases: spills.add(offset)
        elif op & 7 == 1:
            if src in aliases: reads.append(i)
            aliases.discard(dst)
            if op == 0x79 and src == 10 and offset in spills: aliases.add(dst)
        elif op & 7 in (4, 7):
            aliases.discard(dst)
    assert reads and any(i > calls[-1] for i in reads), 'missing fresh retained-task field reads'
    return row[4] + symbol[4], insns, load, guard, calls, reads, contexts

data = Path(sys.argv[1]).read_bytes()
base, insns, load, guard, calls, reads, contexts = verify(data)
bad = bytearray(data)
struct.pack_into('<i', bad, base + guard * 8 + 4, 1)
mutations = [bad]
bad = bytearray(data)
at = next(i for i in range(calls[-1] - 1, calls[0], -1)
          if insns[i][0] in (0xbf, 0x79) and insns[i][1] & 15 == 2)
bad[base + at * 8 + 1] = 0xa2
mutations.append(bad)
bad = bytearray(data)
at = next(i for i in reads if i > calls[-1])
struct.pack_into('<BBhi', bad, base + at * 8, 0x79,
                 (next(iter(contexts)) << 4) | (insns[at][1] & 15), 8, 0)
mutations.append(bad)
for bad in mutations:
    try: verify(bad)
    except AssertionError: pass
    else: raise AssertionError('unchecked/reloaded/wrong storage task accepted')
print('one checked callback task survives helper calls; three mutations refuse')
"#,
        ])
        .arg(&object)
        .output()
        .expect("inspect actual task iterator callback pointer retention");
    assert!(
        output.status.success(),
        "compiled image callback task contract failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The inlined native image/stamp helper stays within three 32-byte stack
/// quanta (96 bytes): its intended code — the same-current-task provenance
/// gate plus the selected-session seed split — occupies the third quantum
/// (actual depth 72), past the earlier two-quantum budget. The
/// kernel-meaningful invariant is the combined root-plus-helper fit in 512
/// bytes, asserted below against the actual roots (currently 288) and
/// independently by the call-chain frame test; the per-helper budget keeps
/// the helper from eating the roots' room (implied root budget 416 against
/// an actual 192). Mutation controls refuse the first byte past each budget
/// (97, and the tightest root overflow 417 against a budgeted helper) plus
/// any nested native call.
#[test]
fn image_entry_native_frame_fits_the_compiled_caller_budget() {
    let directory = tempfile::tempdir().expect("temporary image entry stack contract");
    let object = directory.path().join("p11scope-ebpf");
    fs::write(&object, p11scope::EBPF_OBJECT).expect("write actual embedded BPF object");
    let output = Command::new("python3")
        .args([
            "-I",
            "-c",
            r#"
from pathlib import Path
import struct, sys
sys.path.insert(0, str(Path('scripts').resolve()))
from _loader import load_path
checker = load_path(Path('scripts/check-bpf-map-defs.py'), 'image_stack_checker')

def verify(data):
    elf = checker.Elf(data)
    sections = {elf.indices[name]: (row, body) for name, (row, body) in elf.sections.items()}
    symbols = {symbol[0]: symbol for symbol in elf.symbols
               if symbol[1] & 15 == 2 and symbol[5] and symbol[3]}
    assert 'p11_image_entry' not in symbols, 'nested image entry must be inlined'
    helper = symbols['p11_instance_entry']
    def frame(symbol):
        row, body = sections[symbol[3]]
        insns = [struct.unpack_from('<BBhi', body, at)
                 for at in range(symbol[4], symbol[4] + symbol[5], 8)]
        offsets = []
        for index, (op, reg, offset, immediate) in enumerate(insns):
            # Pin LLVM's direct frame loads/stores and frame-address lowering.
            # This bounded object contract does not replace kernel verification.
            if ((op & 7 in (2, 3) and reg & 15 == 10)
                    or (op & 7 == 1 and reg >> 4 == 10)) and offset < 0:
                offsets.append((row[4] + symbol[4] + index * 8 + 2, -offset))
            if (index and op == 0x07 and immediate < 0
                    and insns[index - 1][:2] == (0xbf, 0xa0 | (reg & 15))):
                offsets.append((row[4] + symbol[4] + index * 8 + 4, -immediate))
        return max((depth for _, depth in offsets), default=0), offsets, insns
    helper_depth, helper_offsets, insns = frame(helper)
    assert helper_depth <= 96, f'native image/stamp frame {helper_depth} exceeds96'
    assert not any((op, reg) == (0x85, 0x10) for op, reg, _, _ in insns), 'nested native call'
    roots = [symbol for name, symbol in symbols.items()
             if name == 'p11_entry' or name.startswith('p11_entry_')]
    assert roots and 'p11_entry' in symbols, 'missing actual diagnostic entry'
    for root in roots:
        depth, _, _ = frame(root)
        assert ((depth + 31) // 32 + (helper_depth + 31) // 32) * 32 <= 512, root[0] + ' combined stack exceeds512'
    return helper, helper_offsets, symbols['p11_entry'], frame(symbols['p11_entry'])[1]

data = Path(sys.argv[1]).read_bytes()
helper, helper_offsets, root, root_offsets = verify(data)
# Mutate actual emitted addressing/call instructions; each regression must refuse.
for offsets, depth in [(helper_offsets, 97), (root_offsets, 417)]:
    bad = bytearray(data)
    at, _ = max(offsets, key=lambda pair: pair[1])
    struct.pack_into('<h' if at % 8 == 2 else '<i', bad, at, -depth)
    try: verify(bad)
    except AssertionError: pass
    else: raise AssertionError('over-budget actual frame accepted')
bad = bytearray(data)
elf = checker.Elf(data)
row, body = next(value for name, value in elf.sections.items() if elf.indices[name] == helper[3])
at = next(at for at in range(helper[4], helper[4] + helper[5], 8) if body[at] == 0x85)
bad[row[4] + at + 1] = 0x10
try: verify(bad)
except AssertionError: pass
else: raise AssertionError('nested native call accepted')
print('actual entry roots and native frame budget pass; three mutations refuse')
"#,
        ])
        .arg(&object)
        .output()
        .expect("inspect actual native entry frame and caller budgets");
    assert!(
        output.status.success(),
        "compiled image stack contract failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn image_continuity_native_entry_index_poison_and_query() {
    let directory = tempfile::tempdir().expect("temporary native image query test");
    let binary = directory.path().join("image-query-tests");
    let compile = Command::new("clang-18")
        .args([
            "-O2",
            "-g",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wno-unknown-attributes",
            "-I",
            "crates/ebpf/native",
            "tests/fixtures/image-identity/query_tests.c",
            "-pthread",
            "-o",
        ])
        .arg(&binary)
        .output()
        .expect("compile native image continuity/query regression");
    assert!(
        compile.status.success(),
        "native image compile failed: {}",
        String::from_utf8_lossy(&compile.stderr)
    );
    let run = Command::new(binary)
        .output()
        .expect("run native image continuity/query regression");
    assert!(
        run.status.success(),
        "native image regression failed: {}",
        String::from_utf8_lossy(&run.stderr)
    );
}

#[test]
fn image_continuity_native_bank_b_cookies_seed_query_and_invalidate() {
    // The same continuity/query regression compiled with the loader gate:
    // the legacy suite must pass unchanged under the extended validity,
    // then the qualified bank-B scenarios seed, query and invalidate.
    let directory = tempfile::tempdir().expect("temporary native bank-B query test");
    let binary = directory.path().join("image-query-bank-b-tests");
    let compile = Command::new("clang-18")
        .args([
            "-O2",
            "-g",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wno-unknown-attributes",
            "-DP11SCOPE_LOADER_GATE",
            "-I",
            "crates/ebpf/native",
            "tests/fixtures/image-identity/query_tests.c",
            "-pthread",
            "-o",
        ])
        .arg(&binary)
        .output()
        .expect("compile native bank-B continuity/query regression");
    assert!(
        compile.status.success(),
        "native bank-B compile failed: {}",
        String::from_utf8_lossy(&compile.stderr)
    );
    let run = Command::new(binary)
        .output()
        .expect("run native bank-B continuity/query regression");
    assert!(
        run.status.success(),
        "native bank-B regression failed: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(
        stdout.contains("qualified bank-B cookies seed, query and invalidate"),
        "the bank-B scenarios must run, not just compile: {stdout}"
    );
}

#[test]
fn instance_epoch_native_hooks_localize_globalize_and_fault_exactly() {
    let directory = tempfile::tempdir().expect("temporary native instance test");
    // Both state sizes (F5): the small-state build must shrink
    // INSTANCE_START (pinned by a static assert in the harness) while the
    // native hook logic passes unchanged. GAP supplies only loss marking;
    // MARKER also runs the existing exec-birth controls. Ordinary builds
    // keep their existing exec assertions and expose no gap selector.
    for small in [false, true] {
        for (mode, flag) in [
            ("ordinary", None),
            ("gap", Some("-DP11SCOPE_JOURNAL_GAP")),
            ("marker", Some("-DP11SCOPE_JOURNAL_MARKER")),
        ] {
            let binary = directory
                .path()
                .join(format!("instance-epoch-tests-small-{small}-{mode}"));
            let mut compiler = Command::new("clang-18");
            compiler.args([
                "-O2",
                "-g",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-Wno-unknown-attributes",
                "-I",
                "crates/ebpf/native",
                "tests/fixtures/instance-epoch/helper_tests.c",
            ]);
            if small {
                compiler.arg("-DP11SCOPE_SMALL_STATE_MAPS");
            }
            compiler.args(flag);
            let compile = compiler
                .arg("-o")
                .arg(&binary)
                .output()
                .expect("execute clang-18 for native instance regression");
            assert!(
                compile.status.success(),
                "native compile failed (small={small} mode={mode}): {}",
                String::from_utf8_lossy(&compile.stderr)
            );
            let run = Command::new(&binary)
                .output()
                .expect("execute native instance regression");
            assert!(
                run.status.success(),
                "native instance regression failed (small={small} mode={mode}): {}",
                String::from_utf8_lossy(&run.stderr)
            );
            let gap = Command::new(&binary).arg("scope-gap").output().unwrap();
            if mode == "ordinary" {
                assert_eq!(gap.status.code(), Some(2));
            } else {
                assert!(
                    gap.status.success(),
                    "{mode}: {}",
                    String::from_utf8_lossy(&gap.stderr)
                );
                assert!(
                    String::from_utf8_lossy(&gap.stdout)
                        .contains("instance scope gap: retained DIRTY/latch controls verified")
                );
            }
        }
    }
}
