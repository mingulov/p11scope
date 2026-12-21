
/// A task name can hold a newline: the metered start-time reader
/// reads the whole stat record and parses past the name, so a live
/// task renamed `c2\nworker` still proves its start time.
#[test]
fn metered_start_time_reads_past_a_newline_in_the_task_name() {
    let (expected, metered) = std::thread::spawn(|| {
        let name = std::ffi::CString::new("c2\nworker").unwrap();
        // SAFETY: PR_SET_NAME reads a NUL-terminated name of this thread.
        assert_eq!(unsafe { libc::prctl(libc::PR_SET_NAME, name.as_ptr()) }, 0);
        // SAFETY: gettid has no preconditions.
        let tid = unsafe { libc::gettid() } as u32;
        let stat = std::fs::read(format!("/proc/{tid}/stat")).unwrap();
        assert!(
            stat.iter().filter(|byte| **byte == b'\n').count() >= 2,
            "the task name holds a newline"
        );
        let expected = crate::process::process_start_time(tid).unwrap();
        let metered = crate::process::metered_start_time(tid, &mut || true)
            .expect("an unmetered read is never refused")
            .ok();
        (expected, metered)
    })
    .join()
    .unwrap();
    assert_eq!(metered, Some(expected));
}

/// An interrupted open is one attempt: no retry under its two units,
/// no close for a descriptor that never opened, and an error result.
#[test]
fn metered_open_interrupted_is_one_attempt() {
    use crate::process::metered_io::{MeteredFile, NativeOp, syscall_test};
    let before = syscall_test::count();
    let mut admitted = 0u64;
    syscall_test::fail_nth(NativeOp::Open, 0, libc::EINTR);
    let opened = MeteredFile::open("/proc/self/stat", &mut || {
        admitted += 1;
        true
    });
    syscall_test::disarm();
    assert!(
        matches!(opened, Some(Err(_))),
        "an interrupted open is an error"
    );
    drop(opened);
    assert_eq!(syscall_test::since(before), vec![NativeOp::Open]);
    assert_eq!(admitted, 2, "the open bought its close");
}

/// Source text with `//` comment lines dropped and string and char
/// literals blanked, so a scan sees code only.
fn code_only(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    for line in source.lines() {
        if line.trim_start().starts_with("//") {
            out.push('\n');
            continue;
        }
        let mut chars = line.chars().peekable();
        while let Some(ch) = chars.next() {
            match ch {
                '"' => {
                    out.push('"');
                    while let Some(inner) = chars.next() {
                        if inner == '\\' {
                            chars.next();
                        } else if inner == '"' {
                            break;
                        }
                    }
                    out.push('"');
                }
                '/' if chars.peek() == Some(&'/') => break,
                _ => out.push(ch),
            }
        }
        out.push('\n');
    }
    out
}

/// The body (braces included) of the first `fn name` in `code`.
fn fn_body<'a>(code: &'a str, name: &str) -> &'a str {
    let start = [format!("fn {name}("), format!("fn {name}<")]
        .iter()
        .filter_map(|signature| code.find(signature.as_str()))
        .min()
        .unwrap_or_else(|| panic!("fn {name} is present"));
    let open = start + code[start..].find('{').expect("a body");
    let mut depth = 0usize;
    for (offset, ch) in code[open..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &code[open..=open + offset];
                }
            }
            _ => {}
        }
    }
    panic!("fn {name} body is closed");
}

/// Every raw syscall token the guard below recognises: opens and
/// file reads (whose `File` drop is a close), metadata calls,
/// readlinks (std's `read_link` retries a full buffer), polls and
/// their retry wrappers, generation probes and native calls.
const RAW_SYSCALL_TOKENS: [&str; 17] = [
    "std::fs::",
    "File::open",
    "OpenOptions",
    "read_link",
    ".metadata()",
    "libc::",
    "read_to_string",
    "read_to_end",
    ".read(",
    "process_start_time",
    "still_the_same",
    "run_while_same",
    "pidfd_ready",
    "poll_pidfd_once",
    "exe_target(",
    "unsafe",
    "drop(",
];

/// The admitted native calls the metered primitives issue, each
/// through the one counting shim (`native`), one per unit. The
/// prepaid close (`NativeOp::Close`) is bought by its open.
const METERED_OPERATIONS: [&str; 11] = [
    "native(NativeOp::Open,",
    "native(NativeOp::Read,",
    "native(NativeOp::Pread,",
    "native(NativeOp::Readlink,",
    "native(NativeOp::Poll,",
    "native(NativeOp::Fstat,",
    "native(NativeOp::Fstatfs,",
    "native(NativeOp::Stat,",
    "native(NativeOp::Statx,",
    "native(NativeOp::Getdents,",
    "native(NativeOp::Kill,",
];

/// The kernel entry points the primitives may reach, only inside a
/// `native(..)` call: std's wrappers retry (`File::open` loops on
/// `EINTR`, `read_link` grows its buffer) and so never appear.
const NATIVE_SYSCALLS: [&str; 12] = [
    "libc::open(",
    "libc::read(",
    "libc::pread(",
    "libc::close(",
    "libc::readlink(",
    "libc::poll(",
    "libc::fstat(",
    "libc::fstatfs(",
    "libc::stat(",
    "libc::statx(",
    "libc::syscall(",
    "libc::kill(",
];

/// Std I/O and errno inspection the primitives may not use: the
/// std wrappers retry under one unit, and an errno kind is no proof
/// (only the module's errno table maps an error to an outcome).
const PRIMITIVE_FORBIDDEN: [&str; 7] = [
    "std::fs::",
    "fs::File",
    "io::Read",
    "OpenOptions",
    "read_at",
    "ErrorKind",
    ".kind()",
];

/// Errno inspection an audited caller may not use: a failed call is
/// unknown, never a proof that a process or link is gone.
const PROOF_FORBIDDEN: [&str; 3] = ["ErrorKind", ".kind()", "raw_os_error"];

/// Byte spans of every `native(` call's argument list in `code`.
fn native_spans(code: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    for (at, _) in code.match_indices("native(") {
        if code[..at]
            .chars()
            .last()
            .is_some_and(|ch| ch.is_alphanumeric() || ch == '_')
        {
            continue;
        }
        let open = at + "native".len();
        let mut depth = 0usize;
        for (offset, ch) in code[open..].char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        spans.push((open, open + offset));
                        break;
                    }
                }
                _ => {}
            }
        }
    }
    spans
}

/// Every `fn` body (name, body) in `code`, in source order.
fn all_fn_bodies(code: &str) -> Vec<(String, &str)> {
    let mut bodies = Vec::new();
    for (at, _) in code.match_indices("fn ") {
        if at > 0
            && code[..at]
                .chars()
                .last()
                .is_some_and(|ch| ch.is_alphanumeric() || ch == '_')
        {
            continue;
        }
        let name: String = code[at + 3..]
            .chars()
            .take_while(|ch| ch.is_alphanumeric() || *ch == '_')
            .collect();
        let after = code[at + 3 + name.len()..].chars().next();
        if name.is_empty() || !matches!(after, Some('(' | '<')) {
            continue;
        }
        // A declaration without a body (a trait method) ends at a
        // `;` outside parentheses and brackets; a definition opens
        // its body with the first `{` there.
        let mut depth = 0i32;
        let mut has_body = false;
        for ch in code[at..].chars() {
            match ch {
                '(' | '[' => depth += 1,
                ')' | ']' => depth -= 1,
                '{' if depth == 0 => {
                    has_body = true;
                    break;
                }
                ';' if depth == 0 => break,
                _ => {}
            }
        }
        if !has_body {
            continue;
        }
        bodies.push((name.clone(), fn_body(&code[at..], &name)));
    }
    bodies
}

/// Ordered admission walk that records, rather than panics on, every
/// operation with no unspent admitted unit before it.
fn admission_violations(
    what: &str,
    body: &str,
    admits: &[&str],
    operations: &[&str],
) -> Vec<String> {
    let mut events: Vec<(usize, bool, &str)> = Vec::new();
    for admit in admits {
        events.extend(body.match_indices(admit).map(|(at, _)| (at, true, *admit)));
    }
    for operation in operations {
        events.extend(
            body.match_indices(operation)
                .map(|(at, _)| (at, false, *operation)),
        );
    }
    events.sort_unstable();
    let mut units = 0usize;
    let mut violations = Vec::new();
    for (at, admit, token) in events {
        if admit {
            units += 1;
        } else if units == 0 {
            violations.push(format!(
                "{what}: `{token}` at byte {at} has no admitted unit"
            ));
        } else {
            units -= 1;
        }
    }
    violations
}

/// Production-file text of a walked root: the full text of every
/// chunk whose file survives in `production_chunks` (moved-out
/// `#[cfg(test)]` children dropped), joined exactly like `read`,
/// so `test_only_ranges` keeps cutting inline test regions as on
/// the monolith. Unsplit files read byte-identical to a plain
/// file read.
fn product_files_source(relative: &str) -> Option<String> {
    let path = format!("src/{relative}");
    let full = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(&path);
    if !full.is_file() {
        return None;
    }
    let kept: std::collections::HashSet<String> =
        crate::test_support::split_sources::production_chunks(&path)
            .iter()
            .map(|chunk| chunk.file.clone())
            .collect();
    let kept_chunks: Vec<_> = crate::test_support::split_sources::read_chunks(&path)
        .into_iter()
        .filter(|chunk| kept.contains(&chunk.file))
        .collect();
    Some(crate::test_support::split_sources::join_chunk_texts(
        &kept_chunks,
    ))
}

/// Production text of a source file through the split-aware reader,
/// code only. Missing files still return [`None`].
fn production_code(relative: &str) -> Option<String> {
    let path = format!("src/{relative}");
    let full = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(&path);
    if !full.is_file() {
        return None;
    }
    Some(code_only(crate::test_support::split_sources::production(
        &path,
    )))
}

/// Audit every native entry reachable from resume, cursor-key, replay
/// and closing-bracket code: admitted calls only, one prepaid close per
/// open, no retries, and no raw calls or proof-by-errno in any caller.
#[test]
fn resume_io_sites_admit_every_syscall() {
    let mut violations: Vec<String> = Vec::new();
    let mut walked = 0usize;
    let raw_free = |what: &str, body: &str, violations: &mut Vec<String>| {
        for token in RAW_SYSCALL_TOKENS {
            if body.contains(token) {
                violations.push(format!(
                    "{what}: raw syscall token `{token}` outside the metered primitives"
                ));
            }
        }
    };
    let proof_free = |what: &str, body: &str, violations: &mut Vec<String>| {
        for token in PROOF_FORBIDDEN {
            if body.contains(token) {
                violations.push(format!(
                    "{what}: `{token}` reads an errno as proof outside the errno table"
                ));
            }
        }
    };

    // 1. The metered primitives.
    match production_code("process/metered_io.rs") {
        None => violations.push("process/metered_io.rs: the metered primitives are missing".into()),
        Some(mut primitives) => {
            let shared = code_only(crate::test_support::split_sources::production(
                "crates/shared/scopekit-procfs/src/metered.rs",
            ));
            let shared_native = fn_body(&shared, "native");
            assert_eq!(shared_native.matches("let result = call();").count(), 1);
            assert!(
                !["loop", "while ", "for "]
                    .iter()
                    .any(|kw| shared_native.contains(kw))
            );
            for name in ["fstat", "fstatfs", "stat_path"] {
                let old = all_fn_bodies(&primitives)
                    .iter()
                    .filter(|(n, _)| n == name)
                    .count();
                let bodies = all_fn_bodies(&shared);
                let mut canonical = bodies.iter().filter(|(n, _)| n == name);
                let body = canonical.next().map(|(_, body)| *body);
                assert!(old == 0 && body.is_some() && canonical.next().is_none());
                primitives.push_str(&format!("\nfn {name}() {}\n", body.unwrap()));
            }
            for token in PRIMITIVE_FORBIDDEN {
                if primitives.contains(token) {
                    violations.push(format!(
                        "metered_io: `{token}` (a retrying std wrapper or an errno read as proof)"
                    ));
                }
            }
            let spans = native_spans(&primitives);
            for syscall in NATIVE_SYSCALLS {
                for (at, _) in primitives.match_indices(syscall) {
                    if !spans.iter().any(|(start, end)| *start < at && at < *end) {
                        violations.push(format!(
                            "metered_io: `{syscall}` at byte {at} bypasses the counting shim"
                        ));
                    }
                }
            }
            for op in METERED_OPERATIONS {
                if !primitives.contains(op) {
                    violations.push(format!("metered_io: no `{op}` primitive"));
                }
            }
            let mut covered = 0usize;
            for (name, body) in all_fn_bodies(&primitives) {
                let operations: usize = METERED_OPERATIONS
                    .iter()
                    .map(|op| body.matches(op).count())
                    .sum();
                covered += operations;
                walked += operations;
                violations.extend(admission_violations(
                    &format!("metered_io::{name}"),
                    body,
                    &["admit()"],
                    &METERED_OPERATIONS,
                ));
                if operations > 0 {
                    for keyword in ["loop", "while ", "for "] {
                        if body.contains(keyword) {
                            violations.push(format!(
                                "metered_io::{name}: `{keyword}` around a native call (a retry)"
                            ));
                        }
                    }
                }
                if (name == "open" || name == "directory") && body.matches("admit()").count() != 2 {
                    violations.push(format!(
                        "metered_io::{name} must buy its open and its close"
                    ));
                }
                if name == "drop"
                    && (operations > 0
                        || body.contains("admit()")
                        || !body.contains("native(NativeOp::Close,"))
                {
                    violations.push("metered_io: the close in drop is prepaid by the open".into());
                }
                if name == "find_line"
                    && !(body.contains("MeteredFile::open(")
                        && body.contains(".read(&mut chunk, admit)"))
                {
                    violations.push("metered_io::find_line reads only through MeteredFile".into());
                }
            }
            let total: usize = METERED_OPERATIONS
                .iter()
                .map(|op| primitives.matches(op).count())
                .sum();
            if total != covered {
                violations.push(format!(
                    "metered_io: {} native calls outside a walked fn",
                    total - covered
                ));
            }
            if covered < METERED_OPERATIONS.len() {
                violations.push(format!("metered_io: only {covered} native calls found"));
            }
        }
    }

    // 2. Callers: no raw token at all.
    let audited: [(&str, &[&str]); 5] = [
        (
            "discovery/scan.rs",
            &[
                "resume_view_exec",
                "cursor_file_key_for",
                "reserve",
                "verdict",
            ],
        ),
        (
            "discovery/identity.rs",
            &[
                "filesystem_without_unique_inodes_metered",
                "file_inodes_are_unique_metered",
                "metered_find_line",
            ],
        ),
        (
            "process.rs",
            &[
                "metered_generation",
                "metered_start_time",
                "metered_pid_generation",
                "metered_closing_proof",
                "cold_closing_proof",
            ],
        ),
        (
            "discovery/scan_pass.rs",
            &["decode_generation_live_cached", "admit_resume_syscall"],
        ),
        (
            "process/view_filesystem.rs",
            &[
                "metered_cold_closing_proof",
                "metered_task",
                "metered_task_ids",
                "metered_leader_at_z",
                "metered_group_current",
            ],
        ),
    ];
    for (file, names) in audited {
        let Some(code) = production_code(file) else {
            violations.push(format!("{file}: unreadable"));
            continue;
        };
        let bodies = all_fn_bodies(&code);
        for name in names {
            let found: Vec<&str> = bodies
                .iter()
                .filter(|(fn_name, _)| fn_name == name)
                .map(|(_, body)| *body)
                .collect();
            if found.is_empty() {
                violations.push(format!("{file}: fn {name} is missing"));
            }
            for body in found {
                raw_free(&format!("{file}::{name}"), body, &mut violations);
                proof_free(&format!("{file}::{name}"), body, &mut violations);
            }
        }
    }
    // The whole resume pass owner performs no raw syscall.
    if let Some(pass) = production_code("discovery/scan_pass.rs") {
        for (name, body) in all_fn_bodies(&pass) {
            raw_free(&format!("scan_pass::{name}"), body, &mut violations);
            if name.contains("live") || name.contains("generation") {
                proof_free(&format!("scan_pass::{name}"), body, &mut violations);
            }
        }
        let admission = fn_body(&pass, "admit_resume_syscall");
        if !(admission.contains("self.stopped_now().is_none()")
            && admission.contains("self.collection_checkpoint(1)"))
        {
            violations.push("admit_resume_syscall: one stop check plus one charged unit".into());
        }
    }

    // 3. Sites in the scan.
    let scan_code = production_code("discovery/scan.rs").expect("scan.rs");
    if scan_code.matches("cursor_file_key_for(").count() != 3 {
        violations.push("cursor_file_key_for: the definition plus two call sites".into());
    }
    for site in [
        "let mut cursor_file_key = cursor_file_key_for(&file, key, budget);",
        "cursor_file_key = cursor_file_key_for(&proof.file, lower_key, budget);",
    ] {
        if !scan_code.contains(site) {
            violations.push(format!("metered call site missing: {site}"));
        }
    }
    if let Some(at) =
        scan_code.find("let cursor_key = match (view.start_time(), cursor_file_key) {")
    {
        let site = &scan_code[at..];
        let site = &site[..site.find("let fingerprint").unwrap_or(site.len())];
        raw_free("cursor-key exec site", site, &mut violations);
        if !(site.contains("resume_view_exec(")
            && site.contains("view.metered_generation(admit)")
            && site.contains("io.exe_link(view, admit)"))
        {
            violations.push("cursor-key exec site: metered generation and bounded readlink".into());
        }
    } else {
        violations.push("cursor-key exec site missing".into());
    }
    if let Some(at) = scan_code.find("let generation = io.final_generation(view, budget);") {
        let bracket = &scan_code[at..];
        let bracket = &bracket[..bracket.find("examined.clear();").unwrap_or(bracket.len())];
        raw_free("closing bracket", bracket, &mut violations);
        let verdicts = bracket
            .matches("closing.verdict(|admit| view.metered_generation(admit))")
            .count();
        if verdicts == 0 || verdicts != bracket.matches("metered_generation(").count() {
            violations.push("closing bracket: probes only through the reserved verdict".into());
        }
    } else {
        violations.push("closing bracket missing".into());
    }
    // The production closing proof: warm views through the metered
    // primitives, the cold retained-member proof kept as it was.
    match scan_code
        .find("impl ScanIo for ProcScanIo")
        .map(|at| &scan_code[at..])
        .and_then(|code| bodies_named(code, "final_generation"))
    {
        Some(body) => {
            if !(body.contains("metered_closing_proof(")
                && body.contains("view.cold_filesystem_observed()"))
            {
                violations.push(
                        "ProcScanIo::final_generation: the warm proof goes through metered_closing_proof"
                            .into(),
                    );
            }
            // One closing path: the metered warm proof, then only the
            // cold retained-member proof, never the generic route
            // that may fall back to the warm leader.
            if body.contains("with_filesystem") || body.matches("cold_closing_proof(").count() != 2
            {
                violations.push(
                    "ProcScanIo::final_generation: a cold arm takes only cold_closing_proof".into(),
                );
            }
            proof_free("ProcScanIo::final_generation", body, &mut violations);
        }
        None => violations.push("ProcScanIo::final_generation missing".into()),
    }
    // Replay outcomes are typed: an unavailable read or a refused
    // re-proof is never read as divergent bytes.
    for (name, required) in [
        ("reread_table_extent", "ReplayRead::Unavailable"),
        ("reprove_cached_table", "ReplayProof::Refused"),
    ] {
        match bodies_named(&scan_code, name) {
            Some(body) if body.contains(required) && !body.contains("Ok(None)") => {}
            Some(_) => violations.push(format!("{name}: typed outcome `{required}`")),
            None => violations.push(format!("{name} missing")),
        }
    }
    match bodies_named(&scan_code, "reread_table_extent") {
        Some(body) => {
            raw_free("reread_table_extent", body, &mut violations);
            let read = body.find("replay_read_at(");
            let stop = body.find("budget.stopped_now()");
            let spend = body.find("budget.spend(1)");
            if !(read.is_some() && read < stop && stop < spend)
                || body.matches("replay_read_at(").count() != 1
                || body.matches("budget.spend(").count() != 1
                || body.contains("read_memory_at(")
            {
                violations.push(
                        "reread_table_extent: one metered replay read admitted by a stop poll and one charge"
                            .into(),
                    );
            }
            walked += 1;
        }
        None => violations.push("reread_table_extent missing".into()),
    }
    // The cold closing proof requires cold custody: the original
    // leader at Z and its live members, never the warm leader route.
    match production_code("process.rs")
        .as_deref()
        .and_then(|code| bodies_named(code, "cold_closing_proof").map(str::to_owned))
    {
        Some(body) => {
            let compact: String = body.split_whitespace().collect();
            if !compact.contains("view_filesystem::metered_cold_closing_proof(&self.pin,")
                || compact.contains("open_for_view")
                || compact.contains("with_filesystem")
                || compact.contains("self.filesystem(")
            {
                violations
                    .push("ProcessView::cold_closing_proof: only the metered cold proof".into());
            }
        }
        None => violations.push("ProcessView::cold_closing_proof missing".into()),
    }
    // The production replay read is the one metered pread.
    match scan_code
        .find("impl ScanMemory for File")
        .map(|at| &scan_code[at..])
        .and_then(|code| bodies_named(code, "replay_read_at"))
    {
        Some(body)
            if body.matches("pread_once(").count() == 1
                && !body.contains("read_at(")
                && !body.contains("read_memory_at")
                && !body.contains("FileExt") => {}
        Some(_) => {
            violations.push("ScanMemory for File::replay_read_at: exactly one metered pread".into())
        }
        None => violations.push("ScanMemory for File::replay_read_at missing".into()),
    }

    // 4. The capped member selection charges each stat read.
    let cgroup_code = production_code("inspect_system/inventory_cgroup.rs").expect("cgroup");
    violations.extend(admission_violations(
        "capped_member_selection",
        fn_body(&cgroup_code, "capped_member_selection"),
        &["charge()"],
        &["read_stat("],
    ));
    walked += 1;

    if walked < 8 {
        violations.push(format!("the guard selected only {walked} operations"));
    }
    assert!(
        violations.is_empty(),
        "{} unmetered site(s):\n{}",
        violations.len(),
        violations.join("\n")
    );
}

/// Capture-diagnostics transport guard: the decode/retry trace lines
/// must reach stderr only through the bounded no-wait sink
/// (`try_stderr_line`), never a direct blocking `eprintln!`. A full
/// pipe or stalled terminal must shed these lines, never park the
/// capture thread. Target-controlled path text stays Debug-quoted at
/// the terminal boundary (no log-line injection).
#[test]
fn decode_trace_lines_use_the_bounded_stderr_sink() {
    let mut violations: Vec<String> = Vec::new();
    let mut walked = 0usize;
    let mut hits = [0usize; 3];
    for relative in ["discovery/scan.rs", "discovery/engine.rs"] {
        // Production code only (this guard's own literals live in the
        // tests mod), through the split-aware reader.
        let production = crate::test_support::split_sources::production(&format!("src/{relative}"));
        let lines: Vec<&str> = production.lines().collect();
        for (slot, marker) in [
            "p11scope: decode-scan",
            "p11scope: decode-staged",
            "p11scope: owe-incomplete",
        ]
        .into_iter()
        .enumerate()
        {
            for (index, line) in lines.iter().enumerate() {
                if !line.contains(marker) {
                    continue;
                }
                hits[slot] += 1;
                walked += 1;
                // The marker's own line first (single-line writes),
                // then upward (multi-line formats).
                let writer =
                    lines[..=index].iter().rev().take(8).find(|prior| {
                        prior.contains("eprintln!") || prior.contains("try_stderr_line")
                    });
                match writer {
                    Some(prior) if prior.contains("try_stderr_line") => {}
                    _ => violations.push(format!(
                        "{relative}: `{marker}` is not written through the bounded sink"
                    )),
                }
                if marker.contains("decode-staged") && !line.contains("{:?}") {
                    violations.push(format!(
                        "{relative}: `{marker}` must Debug-quote its module path"
                    ));
                }
            }
        }
    }
    for (slot, marker) in [
        "p11scope: decode-scan",
        "p11scope: decode-staged",
        "p11scope: owe-incomplete",
    ]
    .into_iter()
    .enumerate()
    {
        if hits[slot] == 0 {
            violations.push(format!("`{marker}` trace is missing"));
        }
    }
    if walked < 5 {
        violations.push(format!("the guard selected only {walked} trace lines"));
    }
    assert!(
        violations.is_empty(),
        "{} unbounded trace site(s):\n{}",
        violations.len(),
        violations.join("\n")
    );
}

/// fd-2 capture for the decode-line gate twins (mirrors the
/// learned-pin capture in engine_tests). Held under the
/// crate-wide verbosity guard, which serializes every fd capture
/// in the test process.
struct DecodeGateStderrCapture {
    saved: std::os::fd::OwnedFd,
}

impl DecodeGateStderrCapture {
    fn start(path: &std::path::Path) -> (Self, std::fs::File) {
        use std::os::unix::io::{AsRawFd as _, FromRawFd as _};
        let file = std::fs::File::create(path).expect("stderr capture file");
        // SAFETY: dup of the stderr fd; checked return.
        let saved_raw = unsafe { libc::dup(2) };
        assert!(saved_raw >= 0, "dup stderr");
        // SAFETY: owned dup from the checked call above.
        let saved = unsafe { std::os::fd::OwnedFd::from_raw_fd(saved_raw) };
        // SAFETY: flush C streams before swapping the fd.
        unsafe {
            libc::fflush(std::ptr::null_mut());
        }
        // SAFETY: stderr (fd 2) redirected to the capture file; checked.
        let redirected = unsafe { libc::dup2(file.as_raw_fd(), 2) };
        assert_eq!(redirected, 2, "redirect stderr");
        (Self { saved }, file)
    }
}

impl Drop for DecodeGateStderrCapture {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd as _;
        // SAFETY: restore stderr from the saved dup; best effort.
        unsafe {
            libc::fflush(std::ptr::null_mut());
            libc::dup2(self.saved.as_raw_fd(), 2);
        }
    }
}

/// Restores `P11SCOPE_CAPTURE_DIAGNOSTICS` on drop. Held under the
/// crate-wide verbosity guard, which serializes every writer and
/// reader of this gate's inputs for the test process.
struct DecodeGateDiagnosticsEnv {
    previous: Option<std::ffi::OsString>,
}

impl DecodeGateDiagnosticsEnv {
    fn set(value: &str) -> Self {
        let previous = std::env::var_os("P11SCOPE_CAPTURE_DIAGNOSTICS");
        // SAFETY: confinement per the struct doc; restored on drop.
        unsafe {
            std::env::set_var("P11SCOPE_CAPTURE_DIAGNOSTICS", value);
        }
        Self { previous }
    }

    fn cleared() -> Self {
        let previous = std::env::var_os("P11SCOPE_CAPTURE_DIAGNOSTICS");
        // SAFETY: confinement per the struct doc; restored on drop.
        unsafe {
            std::env::remove_var("P11SCOPE_CAPTURE_DIAGNOSTICS");
        }
        Self { previous }
    }
}

impl Drop for DecodeGateDiagnosticsEnv {
    fn drop(&mut self) {
        // SAFETY: confinement per the struct doc.
        unsafe {
            match &self.previous {
                Some(value) => std::env::set_var("P11SCOPE_CAPTURE_DIAGNOSTICS", value),
                None => std::env::remove_var("P11SCOPE_CAPTURE_DIAGNOSTICS"),
            }
        }
    }
}

/// A pid no test scans: the decode-scan gate twin drives a scan
/// request for it, so the captured line is this test's own even
/// when other scan tests run concurrently.
const DECODE_GATE_MAGIC_PID: u32 = 424_242;
