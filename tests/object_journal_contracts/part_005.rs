
/// Closed stop gate preserves tracked custody, decided by the shared
/// production admission: the fixture's lifecycle/return entries call
/// back into `stop_gate_admit_with` + production constants over an
/// FFI ops table, driving the same native custody state. Closed-gate
/// entries retire nothing and publish no terminal, while the
/// open-gate control settles through the same wrapped entries.
/// Hostile ops (always-admit / always-deny) must flip the verdicts
/// they govern, proving custody rides on the linked admission.
#[test]
fn object_journal_stop_gate_closed_preserves_custody() {
    use p11scope_ebpf_common::{STOP_GATE_COUNT_MASK, STOP_GATE_STOP, stop_gate_admit_with};
    use std::ffi::CString;
    use std::os::raw::c_int;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};
    let common = std::fs::read_to_string("crates/ebpf-common/src/object_journal.rs")
        .expect("read shared journal contract");
    // The shared reservation qualifies its settlement claim: open-gate
    // cleanup settles retained calls, while a closed gate supplies no
    // such witness.
    assert!(
        common.contains("a closed stop gate admits no such witness"),
        "stop reservation qualified to open-gate settlement"
    );
    let fixture = std::fs::read_to_string("tests/fixtures/object-journal/journal_owner_tests.c")
        .expect("read journal fixture");
    // The fixture carries the FFI admission seam and no handwritten
    // gate of its own: every verdict below comes from the shared
    // `stop_gate_admit_with` linked into this test.
    for token in [
        "struct stop_gate_ops",
        "p11scope_stop_gate_closed",
        "p11scope_stop_gate_open",
    ] {
        assert!(fixture.contains(token), "stop-gate seam present: {token}");
    }
    for shadow in [
        "stop_gate_word",
        "static int stop_gate_enter",
        "static void stop_gate_leave",
        "static void stop_gate_request_stop",
        "1ULL << 63",
    ] {
        assert!(
            !fixture.contains(shadow),
            "no handwritten gate remains: {shadow}"
        );
    }
    // Denial-control words are always initialized: the open section
    // must seed a deterministic sentinel before the wrapped return,
    // as the closed section does, so the always-deny hostile control
    // never reads indeterminate C data. The denied branch asserts the
    // sentinel survives; the admitted branch keeps its join check.
    let open_fn = "static void producer_stop_gate_open_settles";
    let open_at = fixture.find(open_fn).expect("open section present");
    let open_end = fixture[open_at..]
        .find("int p11scope_stop_gate_closed")
        .expect("open section end")
        + open_at;
    let open_body = &fixture[open_at..open_end];
    assert!(
        open_body.contains("denied return leaves words untouched"),
        "open section asserts the sentinel survives the denied call"
    );
    assert!(
        open_body.contains("memset(&sentinel, 0xa5") && open_body.contains("words = sentinel"),
        "open section initializes denial-control words with a sentinel"
    );
    // The bridge: production admission + production constants over one
    // shared word, exposed to the fixture through the ops table.
    static WORD: AtomicU64 = AtomicU64::new(0);
    fn read() -> u64 {
        WORD.compare_exchange(0, 0, Ordering::SeqCst, Ordering::SeqCst)
            .unwrap_or_else(|previous| previous)
    }
    fn add(delta: i64) {
        WORD.fetch_add(delta as u64, Ordering::SeqCst);
    }
    unsafe extern "C" fn gate_reset() {
        WORD.store(0, Ordering::SeqCst);
    }
    unsafe extern "C" fn gate_request_stop() {
        WORD.fetch_or(STOP_GATE_STOP, Ordering::SeqCst);
    }
    unsafe extern "C" fn gate_enter() -> c_int {
        stop_gate_admit_with(read, add) as c_int
    }
    unsafe extern "C" fn gate_leave() {
        add(-1);
    }
    unsafe extern "C" fn gate_always_admit() -> c_int {
        1
    }
    unsafe extern "C" fn gate_always_deny() -> c_int {
        0
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct StopGateOps {
        reset: unsafe extern "C" fn(),
        request_stop: unsafe extern "C" fn(),
        enter: unsafe extern "C" fn() -> c_int,
        leave: unsafe extern "C" fn(),
    }
    // The bridge carries production semantics: pin its word
    // transitions before the fixture runs through them.
    assert_eq!(STOP_GATE_STOP, 1 << 63);
    assert_eq!(STOP_GATE_STOP & STOP_GATE_COUNT_MASK, 0);
    assert_eq!(STOP_GATE_STOP | STOP_GATE_COUNT_MASK, u64::MAX);
    unsafe {
        gate_reset();
        assert_eq!(WORD.load(Ordering::SeqCst), 0);
        assert_eq!(gate_enter(), 1);
        assert_eq!(WORD.load(Ordering::SeqCst), 1);
        gate_request_stop();
        assert_eq!(gate_enter(), 0);
        assert_eq!(WORD.load(Ordering::SeqCst), STOP_GATE_STOP | 1);
        gate_leave();
        assert_eq!(WORD.load(Ordering::SeqCst), STOP_GATE_STOP);
        assert_eq!(gate_enter(), 0);
        gate_reset();
    }
    // The same native fixture state, loaded in-process: the custody
    // sections run against the real native maps, admitted by the
    // bridge above.
    let work = tempfile::tempdir().expect("stop-gate work directory");
    let shared = work.path().join("fixture.so");
    let output = Command::new("clang-18")
        .args([
            "-O2",
            "-g",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-pthread",
            "-fPIC",
            "-shared",
            "-DP11SCOPE_OBJECT_JOURNAL",
            "-I",
            "crates/ebpf/native",
            "tests/fixtures/object-journal/journal_owner_tests.c",
            "-o",
        ])
        .arg(&shared)
        .output()
        .expect("compile stop-gate fixture");
    assert!(
        output.status.success(),
        "fixture compile: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let path = CString::new(shared.as_os_str().as_encoded_bytes()).expect("NUL-free .so path");
    // SAFETY: the path is a valid NUL-free object path; the handle is
    // checked before any symbol resolves through it.
    let handle = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    assert!(!handle.is_null(), "dlopen stop-gate fixture");
    let symbol = |name: &str| {
        let name = CString::new(name).expect("NUL-free symbol");
        // SAFETY: the handle is live; dlsym only reads it.
        let pointer = unsafe { libc::dlsym(handle, name.as_ptr()) };
        assert!(!pointer.is_null(), "fixture entry present: {name:?}");
        pointer
    };
    type Battery = unsafe extern "C" fn(*const StopGateOps) -> c_int;
    // SAFETY: the entries are the `int (const struct stop_gate_ops *)`
    // batteries pinned above; the ops table outlives every call.
    let closed: Battery = unsafe { std::mem::transmute(symbol("p11scope_stop_gate_closed")) };
    let open: Battery = unsafe { std::mem::transmute(symbol("p11scope_stop_gate_open")) };
    let production = StopGateOps {
        reset: gate_reset,
        request_stop: gate_request_stop,
        enter: gate_enter,
        leave: gate_leave,
    };
    // Healthy controls: the closed gate preserves custody and the
    // open gate settles, both admitted by production verdicts.
    // SAFETY: each entry runs its custody section against the
    // fixture's own native state with the ops table above.
    assert_eq!(
        unsafe { closed(&production) },
        0,
        "closed gate preserves custody"
    );
    assert_eq!(unsafe { open(&production) }, 0, "open gate settles");
    // Hostile controls: verdicts that defy the gate must flip the
    // sections they govern — custody rides on the linked admission,
    // never on fixture self-checks.
    let always_admit = StopGateOps {
        enter: gate_always_admit,
        ..production
    };
    assert_ne!(
        unsafe { closed(&always_admit) },
        0,
        "always-admit ops fail the closed section"
    );
    let always_deny = StopGateOps {
        enter: gate_always_deny,
        ..production
    };
    assert_ne!(
        unsafe { open(&always_deny) },
        0,
        "always-deny ops fail the open section"
    );
    // SAFETY: the handle is live and no entry runs past this point.
    unsafe {
        libc::dlclose(handle);
    }
}

/// Lifecycle and journal-return roots admit through the stop gate
/// before touching custody: exec/exit roots return before cleanup and
/// the journal return root returns before the return body when
/// admission fails. The pin matches the ACTUAL admission condition
/// (`if !stop_gate_enter() { return 0; }`), never bare token
/// presence: a disconnected (`&& false`), inverted, or removed gate
/// must fail it, separately for each of the three roots.
#[test]
fn object_journal_lifecycle_roots_gate_cleanup_on_stop() {
    let main_rs = std::fs::read_to_string("crates/ebpf/src/main.rs").expect("read BPF roots");
    let roots_rs =
        std::fs::read_to_string("crates/ebpf/src/journal_roots.rs").expect("read journal roots");
    /// A root gates its delegated call: the ACTUAL admission
    /// condition — admission failure returns before the gated call,
    /// with nothing in between — inside the root's own head.
    /// Whitespace-insensitive; a disconnected (`&& false`),
    /// inverted, or missing condition never matches.
    fn root_gates_before_call(text: &str, root_fn: &str, gated_call: &str) -> bool {
        let root = format!("fn {root_fn}(");
        let Some(start) = text.find(root.as_str()) else {
            return false;
        };
        let after = &text[start..];
        let Some(call) = after.find(gated_call) else {
            return false;
        };
        let head = &after[..call];
        let flat: String = head.chars().filter(|c| !c.is_whitespace()).collect();
        flat.contains("if!stop_gate_enter(){return0;}")
    }
    struct Root<'a> {
        file: &'static str,
        text: &'a str,
        anchor: &'static str,
        block: &'static str,
        root_fn: &'static str,
        gated_call: &'static str,
    }
    let roots = [
        Root {
            file: "main.rs",
            text: &main_rs,
            anchor: "pub fn sched_process_exec(_ctx: RawTracePointContext) -> u32 {\n    if !stop_gate_enter() {\n        return 0;\n    }\n",
            block: "    if !stop_gate_enter() {\n        return 0;\n    }\n",
            root_fn: "sched_process_exec",
            gated_call: "sched_process_exec_impl",
        },
        Root {
            file: "main.rs",
            text: &main_rs,
            anchor: "pub fn sched_process_exit(_ctx: RawTracePointContext) -> u32 {\n    if !stop_gate_enter() {\n        return 0;\n    }\n",
            block: "    if !stop_gate_enter() {\n        return 0;\n    }\n",
            root_fn: "sched_process_exit",
            gated_call: "sched_process_exit_impl",
        },
        Root {
            file: "journal_roots.rs",
            text: &roots_rs,
            anchor: "pub fn p11_return_journal(ctx: RetProbeContext) -> u32 {\n        keep_endpoint_stack(&ctx);\n        if !stop_gate_enter() {\n            return 0;\n        }\n",
            block: "        if !stop_gate_enter() {\n            return 0;\n        }\n",
            root_fn: "p11_return_journal",
            gated_call: "p11_return_impl",
        },
    ];
    for root in &roots {
        assert!(
            root_gates_before_call(root.text, root.root_fn, root.gated_call),
            "{} {} returns before its gated call when admission fails",
            root.file,
            root.root_fn
        );
    }
    // Both lifecycle impls actually reach cleanup: without that, the
    // gate pin above would hold vacuously.
    for (impl_fn, next_fn) in [
        ("fn sched_process_exec_impl", "fn sched_process_exit"),
        ("fn sched_process_exit_impl", "fn cookie_of"),
    ] {
        let start = main_rs.find(impl_fn).expect("lifecycle impl");
        let tail = &main_rs[start..];
        let end = tail[impl_fn.len()..].find(next_fn).expect("impl end") + impl_fn.len();
        assert!(
            tail[..end].contains("p11_owner_cleanup()"),
            "{impl_fn} reaches cleanup"
        );
    }
    // The journal return pin holds non-vacuously too: the gated return
    // reaches native returning through `complete`.
    assert!(
        main_rs.contains("journal_roots::program::complete("),
        "the gated return reaches journal completion"
    );
    let complete_at = roots_rs
        .find("pub(crate) unsafe fn complete(")
        .expect("complete fn");
    let complete_tail = &roots_rs[complete_at..];
    let complete_end = complete_tail
        .find("pub(crate) fn ordinary_return")
        .expect("complete end");
    assert!(
        complete_tail[..complete_end].contains("p11_journal_returning(key, &mut words)"),
        "completion reaches native returning"
    );
    // Negative controls, one triple per root: a bypassed gate (the
    // admission block removed), a disconnected condition (`&& false`:
    // every token present, the verdict unused) and an inverted
    // condition (returns when ADMITTED). Whole-file gate presence
    // stays green on every mutant; the per-root pin must reject the
    // mutated root while its siblings still gate.
    let mut accepted = Vec::new();
    for root in &roots {
        assert_eq!(
            root.text.matches(root.anchor).count(),
            1,
            "{} {} gate anchor",
            root.file,
            root.root_fn
        );
        assert_eq!(
            root.anchor.matches(root.block).count(),
            1,
            "{} {} gate block anchor",
            root.file,
            root.root_fn
        );
        let mutants = [
            ("bypass", root.anchor.replace(root.block, "")),
            (
                "disconnected",
                root.anchor.replace(
                    "if !stop_gate_enter() {",
                    "if !stop_gate_enter() && false {",
                ),
            ),
            (
                "inverted",
                root.anchor
                    .replace("if !stop_gate_enter() {", "if stop_gate_enter() {"),
            ),
        ];
        for (kind, anchor) in &mutants {
            assert_ne!(
                anchor, root.anchor,
                "{} {} {kind} mutant differs",
                root.file, root.root_fn
            );
            let mutant = root.text.replacen(root.anchor, anchor, 1);
            assert!(
                mutant.contains("stop_gate_enter()"),
                "{} {} {kind} keeps gates elsewhere: whole-file presence stays green",
                root.file,
                root.root_fn
            );
            if root_gates_before_call(&mutant, root.root_fn, root.gated_call) {
                accepted.push(format!("{} {} {kind}", root.file, root.root_fn));
            }
            for sibling in &roots {
                let text = if sibling.file == root.file && sibling.root_fn != root.root_fn {
                    &mutant
                } else if sibling.root_fn == root.root_fn {
                    continue;
                } else {
                    sibling.text
                };
                assert!(
                    root_gates_before_call(text, sibling.root_fn, sibling.gated_call),
                    "{} {} {kind}: sibling {} still gates (control)",
                    root.file,
                    root.root_fn,
                    sibling.root_fn
                );
            }
        }
    }
    assert!(
        accepted.is_empty(),
        "mutants the pin accepts (must reject all):\n{}",
        accepted.join("\n")
    );
}

/// Causal mutants against the linked native producer: each mutation is
/// compiled into the actual fixture binary and must turn a passing run
/// red. Source-text presence alone proves none of these orderings.
#[test]
fn object_journal_producer_mutants_are_causal() {
    use std::process::Command;
    let source = std::fs::read_to_string("crates/ebpf/native/object_journal.c")
        .expect("read native journal");
    let work = tempfile::tempdir().expect("mutant work directory");
    // (label, mutation, journal define, fixture argument). The flag
    // selects journal-enabled native code, which the proof and
    // production journal selections share — never "production" alone.
    type MutantCase<'a> = (&'a str, Option<(&'a str, &'a str)>, bool, Option<&'a str>);
    let cases: [MutantCase<'_>; 5] = [
        ("control-combined", None, false, None),
        ("control-producer", None, true, Some("producer")),
        (
            "finish-ignores-cleanup",
            Some((
                "    if (cleanup_committed != 1) {",
                "    if (cleanup_committed == 99U) {",
            )),
            true,
            Some("producer"),
        ),
        (
            "owner-bind-dropped",
            Some((
                "    return owner && key && owner->flags == OWNER_LEASED &&\n        key->pid_tgid == owner->original_pid_tgid;",
                "    return owner && key;",
            )),
            false,
            None,
        ),
        (
            "header-reserved-poisoned",
            Some(("    out[6] = 0;", "    out[6] = 1;")),
            false,
            None,
        ),
    ];
    for (index, (label, mutant, journal, argument)) in cases.into_iter().enumerate() {
        let directory = work.path().join(index.to_string());
        std::fs::create_dir(&directory).unwrap();
        for file in ["task_owner.c", "task_owner.h", "object_journal.h"] {
            std::fs::copy(
                std::path::Path::new("crates/ebpf/native").join(file),
                directory.join(file),
            )
            .unwrap();
        }
        let native = if let Some((before, after)) = mutant {
            assert_eq!(source.matches(before).count(), 1, "{label} mutation anchor");
            source.replace(before, after)
        } else {
            source.clone()
        };
        std::fs::write(directory.join("object_journal.c"), native).unwrap();
        let binary = directory.join("fixture");
        let mut compiler = Command::new("clang-18");
        compiler.args(["-O2", "-g", "-Wall", "-Wextra", "-Werror", "-pthread"]);
        if journal {
            compiler.arg("-DP11SCOPE_OBJECT_JOURNAL");
        }
        compiler
            .arg("-I")
            .arg(&directory)
            .arg("tests/fixtures/object-journal/journal_owner_tests.c")
            .arg("-o")
            .arg(&binary);
        let output = compiler.output().expect("compile mutant fixture");
        assert!(
            output.status.success(),
            "{label} compile: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut run = Command::new(&binary);
        if let Some(argument) = argument {
            run.arg(argument);
        }
        let output = run.output().expect("run mutant fixture");
        assert_eq!(
            output.status.success(),
            mutant.is_none(),
            "{label}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

/// Header parity over the length x kind x u8-flags x identity union:
/// the native `journal_header_valid` (executed by the dedicated
/// fixture, which prints one verdict line per combination) accepts
/// exactly the headers the Rust validators accept. Rust verdicts come
/// from the real `decode_journal_record` dispatcher on mutated
/// otherwise-valid records. The witness body is chosen per length, and
/// for END per the tail-absent bit, so every header tuple gets a valid
/// body and the verdict depends only on the header. The fixture
/// additionally self-pins refusal of every wide (>u8) flag value; its
/// exit status carries that pin because the wire flags byte is u8 and
/// the Rust side has no counterpart. The native validator takes no
/// version word (its writer always emits 1); version stays 1 and
/// reserved stays 0 throughout.
#[test]
fn object_journal_header_parity_native_matches_rust_validators() {
    use p11scope_ebpf_common::object_journal::{
        JOURNAL_END_TAIL_ABSENT, decode_journal_record, end_compact_eligible, pack_compact_end,
    };
    use p11scope_ebpf_common::object_wire::publish_object_descriptors;
    use std::process::Command;

    let temporary = tempfile::tempdir().expect("parity fixture directory");
    let binary = temporary.path().join("journal-header-parity");
    let output = Command::new("clang-18")
        .args([
            "-O2",
            "-g",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-I",
            "crates/ebpf/native",
            "tests/fixtures/object-journal/journal_header_parity.c",
            "-o",
        ])
        .arg(&binary)
        .output()
        .expect("compile parity fixture");
    assert!(
        output.status.success(),
        "parity fixture compile: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = Command::new(&binary).output().expect("run parity fixture");
    assert!(
        output.status.success(),
        "native wide-flags self-check: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let rows = publish_object_descriptors();
    let begin_template = valid_begin();
    let end_full_template = valid_end_full();
    let mut end_absent_template = valid_end_full();
    end_absent_template[5] = JOURNAL_END_TAIL_ABSENT;
    end_absent_template[JOURNAL_COMMON_BYTES + 368..].fill(0);
    let tracked_payload = valid_full_payload();
    let mut absent_payload = tracked_payload;
    absent_payload[368..].fill(0);
    assert!(end_compact_eligible(&tracked_payload));
    assert!(end_compact_eligible(&absent_payload));
    let compact_tracked =
        pack_compact_end(THREAD, SEQUENCE, 0, &tracked_payload).expect("pack tracked compact");
    let compact_absent =
        pack_compact_end(THREAD, SEQUENCE, JOURNAL_END_TAIL_ABSENT, &absent_payload)
            .expect("pack absent compact");
    let mut abandon_template = [0u8; JOURNAL_ABANDON_BYTES];
    header(
        &mut abandon_template,
        JOURNAL_KIND_ABANDON,
        JOURNAL_ABANDON_BYTES,
        0,
    );
    put_u64(&mut abandon_template, 24, 0xAAAA_BBBB_CCCC_DDDD);
    put_u64(&mut abandon_template, 32, 0x1010_1010_1010_1010);
    put_u64(&mut abandon_template, 40, 0x2020_2020_2020_2020);
    put_u32(&mut abandon_template, 48, 11);
    put_u32(&mut abandon_template, 52, JOURNAL_REASON_EXEC_EXIT);
    put_u64(&mut abandon_template, 56, 0x3030_3030_3030_3030);

    // Every witness template validates before mutation; otherwise a
    // broken template would read as a unanimous refusal below.
    assert!(decode_journal_record(&begin_template, &rows).is_some());
    assert!(decode_journal_record(&end_full_template, &rows).is_some());
    assert!(decode_journal_record(&end_absent_template, &rows).is_some());
    assert!(decode_journal_record(&compact_tracked, &rows).is_some());
    assert!(decode_journal_record(&compact_absent, &rows).is_some());
    assert!(decode_journal_record(&abandon_template, &rows).is_some());

    let stdout = String::from_utf8(output.stdout).expect("fixture prints text");
    let mut parsed = 0u64;
    let mut accepts = 0u64;
    let mut unjournaled_pins = 0u32;
    let mut mismatches: Vec<String> = Vec::new();
    for line in stdout.lines() {
        let fields: Vec<u64> = line
            .split_whitespace()
            .map(|field| field.parse().expect("fixture prints numbers"))
            .collect();
        assert_eq!(fields.len(), 6, "six verdict fields: {line}");
        let length = fields[0] as usize;
        let kind = fields[1] as u8;
        let flags = fields[2] as u8;
        let (thread, sequence, native) = (fields[3], fields[4], fields[5] != 0);
        let mut bytes: Vec<u8> = match length {
            JOURNAL_BEGIN_BYTES => begin_template.to_vec(),
            JOURNAL_END_FULL_BYTES => {
                if flags & JOURNAL_END_TAIL_ABSENT != 0 {
                    end_absent_template.to_vec()
                } else {
                    end_full_template.to_vec()
                }
            }
            JOURNAL_END_COMPACT_BYTES => {
                if flags & JOURNAL_END_TAIL_ABSENT != 0 {
                    compact_absent.to_vec()
                } else {
                    compact_tracked.to_vec()
                }
            }
            JOURNAL_ABANDON_BYTES => abandon_template.to_vec(),
            _ => vec![0u8; length],
        };
        if bytes.len() >= JOURNAL_COMMON_BYTES {
            put_u16(&mut bytes, 0, JOURNAL_VERSION);
            put_u16(&mut bytes, 2, length as u16);
            bytes[4] = kind;
            bytes[5] = flags;
            put_u16(&mut bytes, 6, 0);
            put_u64(&mut bytes, 8, thread);
            put_u64(&mut bytes, 16, sequence);
        }
        let rust = decode_journal_record(&bytes, &rows).is_some();
        parsed += 1;
        accepts += u64::from(native && rust);
        if (length == JOURNAL_END_FULL_BYTES || length == JOURNAL_END_COMPACT_BYTES)
            && kind == JOURNAL_KIND_END
            && (flags == 0x04 || flags == 0x06)
            && thread == 0
            && sequence == 0
        {
            assert!(
                native && rust,
                "END+UNJOURNALED+zero must validate on both sides (len={length} flags={flags:#04x})"
            );
            unjournaled_pins += 1;
        }
        if native != rust && mismatches.len() < 12 {
            mismatches.push(format!(
                "len={length} kind={kind} flags={flags:#04x} thread={thread} seq={sequence}: native={native} rust={rust}"
            ));
        }
    }
    assert!(
        mismatches.is_empty(),
        "parity mismatches:\n{}",
        mismatches.join("\n")
    );
    assert_eq!(parsed, 15 * 6 * 256 * 4, "every union combination ran");
    // Accept-set census: BEGIN 2 (flags 0/1 x nonzero key) + END 8 (2
    // lengths x (flags 0/2 x nonzero + flags 4/6 x zero)) + ABANDON 1.
    assert_eq!(accepts, 11, "exact parity accept census");
    assert_eq!(unjournaled_pins, 4, "both END lengths x flags 4/6 pinned");
}

/// Writer twin: the BPF END writer's flag conversion must refuse every
/// unknown bit — including any bit at or above 0x100, which the old
/// `as u8` cast truncated silently — before any header byte is
/// written, and must emit byte-identical headers for the finite valid
/// set. Refusal inputs leave the whole reservation untouched; every
/// produced header is checked through the real END validator below.
#[test]
fn object_journal_end_writer_refuses_unknown_flags_without_writing() {
    use p11scope_ebpf_common::object_journal::{
        JOURNAL_END_FULL_BYTES, JOURNAL_END_TAIL_ABSENT, JOURNAL_END_UNJOURNALED, JOURNAL_KIND_END,
        JOURNAL_VERSION, JournalEndFull, validate_end,
    };

    let refused: &[u32] = &[
        0x01,
        0x03,
        0x05,
        0x07,
        0x08,
        0x09,
        0x0e,
        0x0f,
        0x10,
        0x20,
        0x40,
        0x80,
        0xf0,
        0xf2,
        0xf4,
        0xf6,
        0xfe,
        0xff,
        0x100,
        0x101,
        0x102,
        0x104,
        0x106,
        0x107,
        0x1ff,
        0x200,
        0x8000,
        0x1_0000,
        0x8000_0000,
        0xffff_ffff,
    ];
    for &flags in refused {
        for absent in [false, true] {
            for (thread, sequence) in [(0u64, 0u64), (THREAD, SEQUENCE)] {
                let mut storage = std::mem::MaybeUninit::<JournalEndFull>::uninit();
                unsafe {
                    storage
                        .as_mut_ptr()
                        .cast::<u8>()
                        .write_bytes(0xa5, JOURNAL_END_FULL_BYTES);
                }
                let words = root_writers::ReturnWords {
                    thread,
                    sequence,
                    flags,
                    pad: 0,
                };
                let wrote =
                    unsafe { root_writers::initialize_end(storage.as_mut_ptr(), &words, absent) };
                assert!(
                    !wrote,
                    "flags {flags:#x} absent={absent} thread={thread} seq={sequence} must refuse"
                );
                let bytes = unsafe {
                    std::slice::from_raw_parts(
                        storage.as_ptr().cast::<u8>(),
                        JOURNAL_END_FULL_BYTES,
                    )
                };
                assert!(
                    bytes.iter().all(|byte| *byte == 0xa5),
                    "flags {flags:#x} absent={absent} thread={thread} seq={sequence} must not write any byte"
                );
            }
        }
    }

    // Positive twins: the finite valid set writes exact headers, and
    // each produced header validates through the real END validator
    // against its matching body. These exact bytes are the no-wire-change
    // pin for currently-valid tracked records.
    let descriptor = create_descriptor();
    for (flags, thread, sequence) in [
        (0u32, THREAD, SEQUENCE),
        (u32::from(JOURNAL_END_TAIL_ABSENT), THREAD, SEQUENCE),
        (u32::from(JOURNAL_END_UNJOURNALED), 0, 0),
        (
            u32::from(JOURNAL_END_TAIL_ABSENT | JOURNAL_END_UNJOURNALED),
            0,
            0,
        ),
    ] {
        for absent in [false, true] {
            let mut storage = std::mem::MaybeUninit::<JournalEndFull>::uninit();
            unsafe {
                storage
                    .as_mut_ptr()
                    .cast::<u8>()
                    .write_bytes(0xa5, JOURNAL_END_FULL_BYTES);
            }
            let words = root_writers::ReturnWords {
                thread,
                sequence,
                flags,
                pad: 0,
            };
            let wrote =
                unsafe { root_writers::initialize_end(storage.as_mut_ptr(), &words, absent) };
            assert!(wrote, "flags {flags:#x} absent={absent} must initialize");
            let bytes = unsafe {
                std::slice::from_raw_parts(storage.as_ptr().cast::<u8>(), JOURNAL_END_FULL_BYTES)
            };
            let mut expected = [0u8; 24];
            expected[..2].copy_from_slice(&JOURNAL_VERSION.to_ne_bytes());
            expected[2..4].copy_from_slice(&(JOURNAL_END_FULL_BYTES as u16).to_ne_bytes());
            expected[4] = JOURNAL_KIND_END;
            expected[5] = flags as u8 | if absent { JOURNAL_END_TAIL_ABSENT } else { 0 };
            expected[8..16].copy_from_slice(&thread.to_ne_bytes());
            expected[16..24].copy_from_slice(&sequence.to_ne_bytes());
            assert_eq!(
                &bytes[..24],
                &expected,
                "exact header for flags {flags:#x} absent={absent}"
            );
            assert!(
                bytes[24..392].iter().all(|byte| *byte == 0xa5),
                "payload base untouched for flags {flags:#x} absent={absent}"
            );
            assert!(
                bytes[392..]
                    .iter()
                    .all(|byte| *byte == if absent { 0 } else { 0xa5 }),
                "tail zeroed iff absent for flags {flags:#x} absent={absent}"
            );
            let produced = expected[5];
            let mut record = valid_end_full();
            if produced & JOURNAL_END_TAIL_ABSENT != 0 {
                record[JOURNAL_COMMON_BYTES + 368..].fill(0);
            }
            record[..24].copy_from_slice(&bytes[..24]);
            let row = if produced & JOURNAL_END_TAIL_ABSENT != 0 {
                None
            } else {
                Some(&descriptor)
            };
            assert!(
                validate_end(&record, row).is_some(),
                "writer header flags={flags:#x} absent={absent} validates"
            );
        }
    }
}

/// Journal READY writer: the production journal object carries the READY
/// exec writer (`p11_instance_exec_birth`) beside the DIRTY gap writer and
/// the control map, so a post-closure exec in an opted-in
/// `--key-operations` session publishes READY. The exec root stays.
#[test]
fn object_journal_exec_birth_present_in_journal_object() {
    if !expected_journal_selected() {
        eprintln!(
            "journal not selected in this build (P11SCOPE_JOURNAL=0, or a SMALL, \
             unsafe, proof or counter build): no journal ELF to check"
        );
        return;
    }
    let object =
        aya_obj::Object::parse(p11scope::EBPF_JOURNAL_OBJECT).expect("parse journal object");
    for global in ["p11_instance_exec_birth", "p11_instance_scope_gap"] {
        assert!(
            object
                .functions
                .values()
                .any(|function| function.name == global),
            "the journal object must carry {global} for opted-in births"
        );
    }
    assert!(
        object.maps.contains_key("JOURNAL_MARKER_CTL"),
        "the journal object must carry the marker control map"
    );
    assert!(
        object.programs.contains_key("sched_process_exec"),
        "the journal object must retain its exec root"
    );
}

/// F1 (combined tip): the refused arm splits retired joins from failed
/// retirements through the helper, gated by the coverage predicate. A
/// failed START retirement (`RetirementFailed`) bumps
/// `EVIDENCE_UNMATCHED_RETURNS` even when the predicate (`bump`) is
/// silent (never-active guest: unstamped entry + `COVERAGE_DISABLED`);
/// a retired start with a refused join bumps
/// `EVIDENCE_SEMANTIC_CAPTURE_FAILURES` when the predicate counts and
/// stays silent otherwise. Ring loss stays `OutputFailed`-only.
/// Whitespace/comment-insensitive; the caller supplies the arm body
/// plus its end marker (`let tail =` for the two `main.rs` copies,
/// `let Some(reason)` for the journal copy). Accepts both refused
/// shapes: `if !joined {` (main.rs) and
/// `if !unsafe { continuity_joins(..) } {` (journal_roots.rs).
fn refused_unmatched_is_retirement_aware(body: &str, end_marker: &str) -> bool {
    let refused = if let Some((_, refused)) = body.split_once("if !joined {") {
        refused
    } else if let Some((_, after_pred)) = body.split_once("if !unsafe { continuity_joins") {
        let Some((_, refused)) = after_pred.split_once("} {") else {
            return false;
        };
        refused
    } else {
        return false;
    };
    let Some((refused, _)) = refused.split_once(end_marker) else {
        return false;
    };
    let code: String = refused
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .flat_map(str::split_whitespace)
        .collect();
    let ring_loss =
        "ifoutcome==RefusedBaseOutcome::OutputFailed{bump_evidence(EVIDENCE_RING_LOSS);}";
    let helper = "let(unmatched,semantic)=refused_join_accounting(outcome,bump);";
    let unmatched = "ifunmatched{bump_evidence(EVIDENCE_UNMATCHED_RETURNS);}";
    let semantic = "ifsemantic{bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES);}";
    match (
        code.find(ring_loss),
        code.find(helper),
        code.find(unmatched),
        code.find(semantic),
    ) {
        (Some(loss), Some(helper), Some(unmatched), Some(semantic)) => {
            loss < helper
                && helper < unmatched
                && unmatched < semantic
                && code
                    .matches("bump_evidence(EVIDENCE_UNMATCHED_RETURNS);")
                    .count()
                    == 1
                && code
                    .matches("bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES);")
                    .count()
                    == 1
                && code.matches("bump_evidence(EVIDENCE_RING_LOSS);").count() == 1
        }
        _ => false,
    }
}
