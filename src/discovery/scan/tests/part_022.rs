
/// Drives one scan request for [`DECODE_GATE_MAGIC_PID`] at
/// `verbosity` (plus the diagnostics env var when `with_env`),
/// capturing stderr. The pid never matches the view, so the scan
/// refuses after printing its decode-scan line (the line prints
/// before the pid check); returns the captured text. Asserts the
/// refusal, so an absence assertion on the returned text is
/// non-vacuous.
fn drive_decode_scan_line(
    verbosity: crate::cli::TextVerbosity,
    stderr_path: &std::path::Path,
    with_env: bool,
) -> String {
    assert_ne!(
        DECODE_GATE_MAGIC_PID,
        std::process::id(),
        "the magic pid must not be this test process"
    );
    let _guard = crate::cli::VerbosityTestGuard::set(verbosity);
    let _env = if with_env {
        DecodeGateDiagnosticsEnv::set("1")
    } else {
        // Silent phases must not depend on the ambient shell.
        DecodeGateDiagnosticsEnv::cleared()
    };
    let mut fixture = BracketFixture::new(8, false);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let view = ProcessView::open(ProcessViewId::for_test(71), std::process::id()).unwrap();
    let hooks = HookRegistry::builtin();
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    let (capture, _file) = DecodeGateStderrCapture::start(stderr_path);
    let outcome = scan_process_view_with_io(
        &ScanRequest {
            pid: DECODE_GATE_MAGIC_PID,
            hints: &[],
            hooks: &hooks,
        },
        &view,
        &mut budget,
        &mut fixture,
    );
    drop(capture);
    assert!(
        outcome.is_err(),
        "the mismatched pid refuses at {verbosity:?}"
    );
    std::fs::read_to_string(stderr_path).expect("read captured stderr")
}

/// The per-scan decode line prints only under the diagnostics env
/// var: plain `-v` stays silent while the scan still runs.
#[test]
fn decode_scan_line_prints_only_under_the_diagnostics_env() {
    let dir = tempfile::tempdir().expect("stderr dir");
    let silent = dir.path().join("v.stderr");
    let stderr = drive_decode_scan_line(crate::cli::TextVerbosity::Verbose, &silent, false);
    assert!(
        !stderr.contains(&format!("decode-scan pid={DECODE_GATE_MAGIC_PID}")),
        "plain -v prints no decode-scan line: {stderr:?}"
    );
    let loud = dir.path().join("env.stderr");
    let stderr = drive_decode_scan_line(crate::cli::TextVerbosity::Concise, &loud, true);
    assert!(
        stderr.contains(&format!("decode-scan pid={DECODE_GATE_MAGIC_PID}")),
        "the diagnostics env var prints the decode-scan line: {stderr:?}"
    );
}

/// Drives one roomy scan (its module completes: the plain
/// decode-staged site) and one work-starved scan (it stops
/// mid-tables: the stopped decode-staged site) at `verbosity`
/// (plus the diagnostics env var when `with_env`), capturing
/// stderr. The tight ceiling is a quarter of the roomy run's
/// measured work, which lands inside the tables sweep (a ceiling
/// profile pins this: lower stops pre-module, higher reaches the
/// plain site). A work-starved bracket clears the tight run's
/// modules, so only its stop proves it ran. Returns the captured
/// text with the fixture path, the roomy module count and whether
/// the tight scan stopped, so absence assertions are non-vacuous.
fn drive_decode_staged_lines(
    verbosity: crate::cli::TextVerbosity,
    stderr_path: &std::path::Path,
    with_env: bool,
) -> (String, String, usize, bool) {
    let _guard = crate::cli::VerbosityTestGuard::set(verbosity);
    let _env = if with_env {
        DecodeGateDiagnosticsEnv::set("1")
    } else {
        // Silent phases must not depend on the ambient shell.
        DecodeGateDiagnosticsEnv::cleared()
    };
    let mut fixture = BracketFixture::new(8, false);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let (capture, _file) = DecodeGateStderrCapture::start(stderr_path);
    let mut roomy_budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    let roomy = fixture.run(&mut roomy_budget).unwrap();
    let healthy = roomy_budget.work_units_count();
    let mut tight_budget = CaptureWorkBudget::with_work_ceiling(healthy / 4);
    let _tight = fixture.run(&mut tight_budget).unwrap();
    let tight_stopped = tight_budget.stopped_reason().is_some();
    drop(capture);
    let stderr = std::fs::read_to_string(stderr_path).expect("read captured stderr");
    let path = fixture.path.display().to_string();
    (stderr, path, roomy.modules().len(), tight_stopped)
}

/// Both per-module decode-staged lines print only under the
/// diagnostics env var: plain `-v` stays silent while both scans
/// still run (one completes its module, one stops mid-tables).
#[test]
fn decode_staged_lines_print_only_under_the_diagnostics_env() {
    let dir = tempfile::tempdir().expect("stderr dir");
    let silent = dir.path().join("v.stderr");
    let (stderr, path, roomy_modules, tight_stopped) =
        drive_decode_staged_lines(crate::cli::TextVerbosity::Verbose, &silent, false);
    assert_eq!(roomy_modules, 1, "the roomy scan staged its module");
    assert!(tight_stopped, "the starved scan stopped");
    assert!(
        !stderr.contains(&path),
        "plain -v prints no decode-staged line: {stderr:?}"
    );
    let loud = dir.path().join("env.stderr");
    let (stderr, path, roomy_modules, tight_stopped) =
        drive_decode_staged_lines(crate::cli::TextVerbosity::Concise, &loud, true);
    assert_eq!(
        (roomy_modules, tight_stopped),
        (1, true),
        "both scans reached their sites"
    );
    let staged: Vec<&str> = stderr
        .lines()
        .filter(|line| line.contains("decode-staged") && line.contains(&path))
        .collect();
    assert_eq!(
        staged.len(),
        2,
        "the diagnostics env var prints both decode-staged lines: {stderr:?}"
    );
    assert!(
        staged.iter().any(|line| line.contains("stopped=true")),
        "one line is the stopped site: {staged:?}"
    );
    assert!(
        staged.iter().any(|line| !line.contains("stopped=")),
        "one line is the plain site: {staged:?}"
    );
}

/// Byte ranges of test-only regions: `#[test]` / `#[cfg(test)]`
/// items (including whole tests modules), brace-matched so
/// interspersed helpers are skipped like the tests mods
/// themselves. Only line-start attributes count (rustfmt puts
/// real attributes on their own lines), so markers quoted in
/// strings, comments, or other guards' patterns never match.
/// The exact-count pins below trip loudly on any skip drift in
/// either direction, so naive matching here fails closed.
fn test_only_ranges(source: &str) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut offset = 0usize;
    for raw in source.split_inclusive('\n') {
        let line_start = offset;
        offset += raw.len();
        let trimmed = raw.trim_start();
        if !trimmed.starts_with("#[test]") && !trimmed.starts_with("#[cfg(test)]") {
            continue;
        }
        if in_test_ranges(&ranges, line_start) {
            continue;
        }
        let after = &source[line_start..];
        let semi = after.find(';').unwrap_or(usize::MAX);
        let open = after.find('{').unwrap_or(usize::MAX);
        if open >= semi {
            ranges.push((line_start, line_start + semi + 1));
            continue;
        }
        let mut depth = 0usize;
        let mut end = source.len();
        for (at, ch) in after[open..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = line_start + open + at + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        ranges.push((line_start, end));
    }
    ranges
}

fn in_test_ranges(ranges: &[(usize, usize)], pos: usize) -> bool {
    ranges.iter().any(|&(start, end)| pos >= start && pos < end)
}

/// Copy of `source` with the contents of every string, char
/// literal, and comment replaced by spaces (newlines and length
/// preserved, so line splits and byte offsets still apply).
/// Structural scans (region matching, literal bodies, shape
/// matching) run on this text so quoted code-like text can never
/// skew a match; content checks that need real text read the
/// original lines at the same offsets.
fn blank_strings_and_comments(source: &str) -> String {
    fn blank_to(out: &mut [u8], from: usize, to: usize) {
        for byte in &mut out[from..to] {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
    }
    let bytes = source.as_bytes();
    let mut out = bytes.to_vec();
    let mut i = 0usize;
    while i < bytes.len() {
        let rest = &bytes[i..];
        // Line comment to end of line.
        if rest.starts_with(b"//") {
            let mut end = i;
            while end < bytes.len() && bytes[end] != b'\n' {
                end += 1;
            }
            blank_to(&mut out, i, end);
            i = end;
            continue;
        }
        // Block comment, nesting like rustc.
        if rest.starts_with(b"/*") {
            let start = i;
            let mut depth = 0usize;
            while i < bytes.len() {
                if bytes[i..].starts_with(b"/*") {
                    depth += 1;
                    i += 2;
                } else if bytes[i..].starts_with(b"*/") {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            blank_to(&mut out, start, i);
            continue;
        }
        // Raw string r#"..."# (any hash count).
        if rest[0] == b'r' {
            let mut hashes = 0usize;
            while rest.get(1 + hashes) == Some(&b'#') {
                hashes += 1;
            }
            if rest.get(1 + hashes) == Some(&b'"') {
                let start = i;
                let mut close = Vec::with_capacity(1 + hashes);
                close.push(b'"');
                close.extend(std::iter::repeat_n(b'#', hashes));
                i += 1 + hashes + 1;
                while i < bytes.len() && !bytes[i..].starts_with(&close) {
                    i += 1;
                }
                i = (i + close.len()).min(bytes.len());
                blank_to(&mut out, start, i);
                continue;
            }
        }
        // Ordinary string with escapes.
        if rest[0] == b'"' {
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            blank_to(&mut out, start, i);
            continue;
        }
        // Char literal ('x', escapes); a bare lifetime has no
        // closing quote nearby and is left alone (it carries no
        // braces or dots that matter here).
        if rest[0] == b'\''
            && let Some(end) = [3usize, 4, 5, 6]
                .into_iter()
                .map(|len| i + len)
                .find(|&end| {
                    end <= bytes.len()
                        && bytes[end - 1] == b'\''
                        && !bytes[i + 1..end - 1].contains(&b'\'')
                        && !bytes[i + 1..end - 1].contains(&b'\n')
                })
        {
            blank_to(&mut out, i, end);
            i = end;
            continue;
        }
        i += 1;
    }
    String::from_utf8(out).expect("blanking preserves UTF-8 boundaries")
}

/// Body of the braced item whose `{` sits at byte `open` (the
/// braces included). Runs to end-of-file when unbalanced; the
/// count pins below trip loudly if that ever hides a site.
fn brace_matched_body(source: &str, open: usize) -> &str {
    let mut depth = 0usize;
    for (at, ch) in source[open..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &source[open..open + at + 1];
                }
            }
            _ => {}
        }
    }
    &source[open..]
}

/// Decode-attempt provenance guard: `table_decode_attempted` fails
/// closed by construction. Every constructor defaults it to `false`
/// (pinned per file — any other site writing the bit fails);
/// exactly one production site originates `true` (the memory-backed
/// sweep entry, marked `ATTEMPT-PRODUCER`); truth moves forward only
/// through the enumerated propagations (replay restore, copy
/// inherit, merge OR, metadata-restoration carry); scanned modules
/// move into reconciled rows whole (no reconstruction, pinned
/// shapes). Any other production write is a fail-open: a gap for a
/// module that was never decoded. Test staging is free but lives in
/// test regions.
#[test]
fn table_decode_attempted_has_a_single_producer() {
    let mut violations: Vec<String> = Vec::new();
    let mut producers = 0usize;
    let mut restores = 0usize;
    let mut merges = 0usize;
    let mut copies = 0usize;
    let mut carries = 0usize;
    let mut false_counts: std::collections::BTreeMap<&str, usize> =
        std::collections::BTreeMap::new();
    let mut move_shapes: Vec<String> = Vec::new();
    let mut walked = 0usize;
    for relative in [
        "discovery/scan.rs",
        "discovery/engine.rs",
        "discovery/identity.rs",
        "attach.rs",
        "inspect.rs",
        "inspect_system.rs",
        "plan.rs",
        "render.rs",
        "metrics.rs",
        "metrics/counter_projection.rs",
        "metrics/counter_reader.rs",
        "discovery/inventory_attach_set.rs",
    ] {
        // Split-aware reads only for split files: production() leaves a
        // dangling #[cfg(test)] tail on pub(crate) mod tests files (engine,
        // plan, render, inventory_attach_set), which overflows the range
        // walker below, so those roots read full file text with inline
        // test regions cut by test_only_ranges. Moved-out #[cfg(test)]
        // children are dropped per root (product_files_source):
        // counting their fixtures would turn the 0-site invariant
        // into a fixture count. Unsplit files keep their
        // byte-identical read. identity.rs is also split: read it
        // through the split-aware helper (code-only; identity.rs
        // holds no markers here).
        let source = if relative == "discovery/scan.rs" {
            crate::test_support::split_sources::production("src/discovery/scan.rs").to_string()
        } else if relative == "discovery/identity.rs" {
            production_code(relative).unwrap_or_else(|| panic!("{relative} must be readable"))
        } else {
            product_files_source(relative).unwrap_or_else(|| panic!("{relative} must be readable"))
        };
        if relative == "render.rs" {
            // Routing proof: MID_FLIGHT_REASON lives only in the
            // split children, so a root-only read fails here.
            assert!(
                source.contains("MID_FLIGHT_REASON"),
                "render.rs read must cover its split children"
            );
        }
        // Structural scans (regions, literal bodies) run on the
        // brace-blanked text; content checks read original lines.
        let masked = blank_strings_and_comments(&source);
        let ranges = test_only_ranges(&masked);
        // Production lines with byte offsets (test regions cut out).
        // Line splitting follows the original text; offsets match
        // the masked text byte for byte.
        let mut prod: Vec<(usize, &str)> = Vec::new();
        let mut offset = 0usize;
        for (number, raw) in source.split_inclusive('\n').enumerate() {
            if !in_test_ranges(&ranges, offset) {
                prod.push((number + 1, raw.trim_end()));
            }
            offset += raw.len();
        }
        // Field writes.
        for (index, (number, line)) in prod.iter().enumerate() {
            if !line.contains("table_decode_attempted") {
                continue;
            }
            walked += 1;
            let here = format!("{relative}:{number}");
            if line.contains("pub table_decode_attempted: bool,") {
                continue;
            }
            if line.contains("table_decode_attempted: false,") {
                *false_counts.entry(relative).or_insert(0) += 1;
                continue;
            }
            if line.contains("table_decode_attempted: true") {
                violations.push(format!(
                    "{here}: constructors must not originate the bit (default false)"
                ));
                continue;
            }
            if line.contains("|= incoming.table_decode_attempted") {
                merges += 1;
                continue;
            }
            if line.contains("table_decode_attempted: source.table_decode_attempted,") {
                copies += 1;
                continue;
            }
            if line.contains("= current.scanned.table_decode_attempted") {
                carries += 1;
                continue;
            }
            if line.contains("table_decode_attempted = true") {
                let marked = prod[..index]
                    .iter()
                    .rev()
                    .take(10)
                    .any(|(_, prior)| prior.contains("ATTEMPT-PRODUCER"));
                let restored = prod[..index]
                    .iter()
                    .rev()
                    .take(10)
                    .any(|(_, prior)| prior.contains("ATTEMPT-RESTORE"));
                match (marked, restored) {
                        (true, false) => producers += 1,
                        (false, true) => restores += 1,
                        _ => violations.push(format!(
                            "{here}: `= true` needs exactly one ATTEMPT-PRODUCER or ATTEMPT-RESTORE marker above it"
                        )),
                    }
                continue;
            }
            if line.contains(':') || line.contains('=') || line.contains("|=") {
                violations.push(format!("{here}: unlisted production write to the bit"));
            }
            // else: a read (the backstop predicate) — free.
        }
        // Reconstructed literals and pass-through moves, matched on
        // blanked text so nesting (and only real nesting) sets the
        // body bounds. Scanned-field shapes carry no braces, so the
        // masked text reads them identically.
        let mut pos = 0usize;
        for raw in source.split_inclusive('\n') {
            let line_start = pos;
            pos += raw.len();
            if in_test_ranges(&ranges, line_start) {
                continue;
            }
            let line = raw.trim_end();
            // Declarations and signatures are not constructions.
            let head = line.trim_start();
            if head.starts_with("pub struct ")
                || head.starts_with("struct ")
                || head.starts_with("impl ")
                || line.contains("->")
            {
                continue;
            }
            if let Some(open) = line.find("ScannedModule {") {
                let body = brace_matched_body(&masked, line_start + open + "ScannedModule ".len());
                for body_line in body.lines() {
                    if body_line.trim_start().starts_with("..") {
                        violations.push(format!(
                                "{relative}: struct-update reconstruction of a scanned module is forbidden (move whole values)"
                            ));
                        break;
                    }
                }
            }
            if let Some(open) = line.find("ReconciledModule {") {
                let body =
                    brace_matched_body(&masked, line_start + open + "ReconciledModule ".len());
                for body_line in body.lines() {
                    let field = body_line.trim();
                    if field == "scanned,"
                        || field.starts_with("scanned:")
                        || field.starts_with("scanned =")
                    {
                        move_shapes.push(field.to_string());
                    }
                }
            }
        }
    }
    for (name, count) in [
        ("ATTEMPT-PRODUCER", producers),
        ("ATTEMPT-RESTORE", restores),
        ("merge OR", merges),
        ("copy inherit", copies),
        ("restoration carry", carries),
    ] {
        if count != 1 {
            violations.push(format!("expected exactly one {name} site, found {count}"));
        }
    }
    for (file, expected) in [
        ("discovery/scan.rs", 1),
        ("discovery/engine.rs", 4),
        ("discovery/identity.rs", 0),
        ("attach.rs", 0),
        ("inspect.rs", 0),
        ("inspect_system.rs", 0),
        ("plan.rs", 0),
        ("render.rs", 0),
        ("metrics.rs", 0),
        ("metrics/counter_projection.rs", 0),
        ("metrics/counter_reader.rs", 0),
        ("discovery/inventory_attach_set.rs", 0),
    ] {
        let found = false_counts.get(file).copied().unwrap_or(0);
        if found != expected {
            violations.push(format!(
                    "{file}: expected {expected} default-false production site(s), found {found} (extend the guard and the site table after review)"
                ));
        }
    }
    move_shapes.sort();
    let mut expected_moves = vec![
        "scanned,".to_string(),
        "scanned: self.module.take().ok_or(GraphRefusal::Identity)?,".to_string(),
    ];
    expected_moves.sort();
    if move_shapes != expected_moves {
        violations.push(format!(
                "reconciled pass-through moves must be exactly the two pinned whole-value shapes, found {move_shapes:?}"
            ));
    }
    if walked < 10 {
        violations.push(format!("the guard selected only {walked} field lines"));
    }
    assert!(
        violations.is_empty(),
        "{} provenance violation(s):\n{}",
        violations.len(),
        violations.join("\n")
    );
}

fn bodies_named<'a>(code: &'a str, name: &str) -> Option<&'a str> {
    all_fn_bodies(code)
        .into_iter()
        .find(|(fn_name, _)| fn_name == name)
        .map(|(_, body)| body)
}

#[test]
fn record_decode_cursor_reclaims_dead_then_oldest_completed_never_live_unfinished() {
    let live_pid = std::process::id();
    let live_start = crate::process::process_start_time(live_pid).unwrap();
    // No such pid: every cursor keyed here reads dead.
    let dead_pid = u32::MAX - 1;
    let cursor = |pid: u32, start: u64, inode: u64, complete: bool, seq: u64| {
        let (key, mut cursor) = decode_cursor_for_test(pid, start, inode, complete, seq);
        // One fingerprint entry per cursor so bytes differ by size.
        cursor.fingerprint = vec![
            MappingFingerprintEntry {
                start: 0,
                end: 0x1000,
                file_offset: 0,
                permissions: *b"rw-p",
            };
            16
        ];
        (key, cursor)
    };
    let one = {
        let (key, cursor) = cursor(1, 2, 3, true, 0);
        decode_cursor_bytes(&key, &cursor)
    };
    // Two cursors fit, three do not.
    let limits = || tight_export_limits(one * 2 + one / 2);
    let mut budget = CaptureWorkBudget::for_inventory(limits())
        .with_retained_file_facts(RetainedFileFacts::default());
    // Oldest completed, then a dead unfinished generation.
    let (old_key, old) = cursor(11, 12, 21, true, 0);
    assert!(budget.record_decode_cursor(old_key.clone(), old));
    let (dead_key, dead) = cursor(dead_pid, 13, 22, false, 1);
    assert!(budget.record_decode_cursor(dead_key.clone(), dead));
    // A live unfinished cursor evicts the dead generation first
    // (not the oldest completed: dead work can never resume).
    let (live_key, live) = cursor(live_pid, live_start, 23, false, 2);
    assert!(budget.record_decode_cursor(live_key.clone(), live));
    assert!(
        budget.decode_cursor(&dead_key).is_none(),
        "the dead generation reclaims first"
    );
    assert!(
        budget.decode_cursor(&old_key).is_some(),
        "the oldest completed survives while dead entries exist"
    );
    assert!(budget.decode_cursor(&live_key).is_some());
    // One more completed cursor evicts the oldest completed now that
    // no dead entries remain; the live unfinished cursor stays.
    let (new_key, new) = cursor(31, 32, 24, true, 3);
    assert!(budget.record_decode_cursor(new_key.clone(), new));
    assert!(
        budget.decode_cursor(&old_key).is_none(),
        "the oldest completed reclaims next"
    );
    assert!(
        budget.decode_cursor(&live_key).is_some(),
        "a live unfinished cursor is never evicted"
    );
    // A single cursor bigger than the ceiling refuses without
    // destroying anything carried.
    let (big_key, mut big) = cursor(41, 42, 25, false, 4);
    big.fingerprint = vec![
        MappingFingerprintEntry {
            start: 0,
            end: 0x1000,
            file_offset: 0,
            permissions: *b"rw-p",
        };
        1 << 20
    ];
    assert!(!budget.record_decode_cursor(big_key, big));
    assert!(
        budget.decode_cursor(&live_key).is_some() && budget.decode_cursor(&new_key).is_some(),
        "a refused insertion keeps the carried cursors"
    );
    assert_eq!(
        budget.take_retained_file_facts().cursor_counts(),
        CursorCounts {
            cursors: 2,
            unfinished: 1,
        },
        "the live unfinished plus the new completed cursor carry to the next pass"
    );
}

/// Group order: unfinished objects oldest-first (stable), everything
/// else in B-tree order; without unfinished cursors the order is
/// byte-identical to the input.
#[test]
fn decode_resume_orders_unfinished_objects_oldest_first() {
    let maps = parse_maps(
            b"1000-2000 r-xp 00000000 08:01 7 /lib/a.so\n3000-4000 r--p 00000000 08:01 7 /lib/a.so\n5000-6000 r-xp 00000000 08:01 8 /lib/b.so\n7000-8000 r--p 00000000 08:01 8 /lib/b.so\n9000-a000 r-xp 00000000 08:01 9 /lib/c.so\nb000-c000 r--p 00000000 08:01 9 /lib/c.so\n",
        )
        .unwrap();
    let groups = candidate_groups(&maps);
    assert_eq!(groups.len(), 3);
    let order = |ordered: Vec<(ObjectKey, Vec<&MapEntry>)>| {
        ordered.iter().map(|(key, _)| key.inode).collect::<Vec<_>>()
    };
    // Negative control: no cursors, B-tree order preserved exactly.
    let bare = CaptureWorkBudget::default();
    assert_eq!(
        order(bare.order_groups_for_resume(7, Some(9), groups.clone())),
        vec![7, 8, 9]
    );
    // Unfinished B (seq 5) and A (seq 2): oldest first, C stays last.
    let mut budget =
        CaptureWorkBudget::default().with_retained_file_facts(RetainedFileFacts::default());
    for (inode, seq) in [(8u64, 5u64), (7u64, 2u64)] {
        let (key, cursor) = decode_cursor_for_test(7, 9, inode, false, seq);
        assert!(budget.record_decode_cursor(key, cursor));
    }
    assert_eq!(
        order(budget.order_groups_for_resume(7, Some(9), groups)),
        vec![7, 8, 9],
        "unfinished oldest-first (A seq 2 before B seq 5), C last"
    );
}

/// Member order: pids holding unfinished cursors scan first,
/// oldest-first; without unfinished cursors the order is untouched.
#[test]
fn order_pids_for_resume_scans_unfinished_members_first() {
    let mut bare = vec![5u32, 3, 9];
    CaptureWorkBudget::default().order_pids_for_resume(&mut bare);
    assert_eq!(bare, vec![5, 3, 9], "no cursors: order untouched");
    let mut budget =
        CaptureWorkBudget::default().with_retained_file_facts(RetainedFileFacts::default());
    for (pid, seq) in [(9u32, 1u64), (5u32, 0u64)] {
        let (key, cursor) = decode_cursor_for_test(pid, 7, u64::from(pid) + 100, false, seq);
        assert!(budget.record_decode_cursor(key, cursor));
    }
    let mut pids = vec![5u32, 3, 9];
    budget.order_pids_for_resume(&mut pids);
    assert_eq!(
        pids,
        vec![5, 9, 3],
        "unfinished oldest-first, the rest stable"
    );
}

/// The view gap reports done/total/cached-tables while unfinished
/// and vanishes once everything completes (or for other views).
#[test]
fn view_in_progress_gap_reports_done_total_tables() {
    let mut budget =
        CaptureWorkBudget::default().with_retained_file_facts(RetainedFileFacts::default());
    // Two completed (one cached table each) plus one unfinished.
    for (inode, complete, tables) in [
        (11u64, true, 1usize),
        (12u64, true, 1usize),
        (13u64, false, 0usize),
    ] {
        let (key, mut cursor) = decode_cursor_for_test(7, 9, inode, complete, inode);
        cursor.cached_tables = vec![
            crate::discovery::scan::ScannedTable {
                version: (2, 40),
                walk: "full",
                entries: Vec::new(),
                null_entries: Vec::new(),
                unpinned: Vec::new(),
                address: 0x1000,
                file_offset: Some(0x200),
                live_return: false,
                manifest_supported: false,
                extension_impossible: false,
            };
            tables
        ];
        assert!(budget.record_decode_cursor(key, cursor));
    }
    assert_eq!(
        budget.view_scan_progress(7, Some(9)),
        Some((2, 3, 2)),
        "the progress tuple feeds gap filtering directly"
    );
    let gap = budget
        .view_in_progress_gap(7, Some(9))
        .expect("unfinished view names its gap");
    assert_eq!(gap.0, SCAN_IN_PROGRESS_SUBJECT);
    assert_eq!(
        gap.1,
        "scan in progress: 2 of 3 objects finished (2 tables decoded so far); \
             the next pass resumes where this one stopped"
    );
    assert_eq!(
        budget.view_in_progress_gap(8, Some(9)),
        None,
        "other views get no gap"
    );
}

/// Cursor admission without pressure performs zero process-liveness
/// probes: 64 unfinished cursors with ample headroom insert and update
/// with no `/proc` census ahead of the fit check.
#[test]
fn cursor_admission_without_pressure_probes_no_processes() {
    let mut budget =
        CaptureWorkBudget::default().with_retained_file_facts(RetainedFileFacts::default());
    for index in 0..64u32 {
        let pid = u32::MAX - index;
        let (key, cursor) =
            decode_cursor_for_test(pid, u64::from(index) + 1000, u64::from(index), false, 0);
        assert!(budget.record_decode_cursor(key, cursor));
    }
    assert_eq!(
        budget.decode_liveness_probes(),
        0,
        "in-budget inserts probe no processes"
    );
    // Updates (same keys, advanced frontiers) stay probe-free too.
    for index in 0..64u32 {
        let pid = u32::MAX - index;
        let (key, mut cursor) =
            decode_cursor_for_test(pid, u64::from(index) + 1000, u64::from(index), false, 0);
        cursor.tables.word = 10;
        assert!(budget.record_decode_cursor(key, cursor));
    }
    assert_eq!(
        budget.decode_liveness_probes(),
        0,
        "in-budget updates probe no processes"
    );
}

/// Reclamation under pressure probes each distinct generation once:
/// cursors sharing one generation cost one probe, and victim selection
/// reuses the cached result instead of repeating process I/O.
#[test]
fn cursor_reclamation_probes_each_generation_once() {
    let cursor = |pid: u32, start: u64, inode: u64, complete: bool, seq: u64| {
        let (key, mut cursor) = decode_cursor_for_test(pid, start, inode, complete, seq);
        cursor.fingerprint = vec![
            MappingFingerprintEntry {
                start: 0,
                end: 0x1000,
                file_offset: 0,
                permissions: *b"rw-p",
            };
            16
        ];
        (key, cursor)
    };
    let one = {
        let (key, cursor) = cursor(1, 2, 3, true, 0);
        decode_cursor_bytes(&key, &cursor)
    };
    let limits = || tight_export_limits(one * 2 + one / 2);
    let mut budget = CaptureWorkBudget::for_inventory(limits())
        .with_retained_file_facts(RetainedFileFacts::default());
    // Two cursors sharing one dead generation plus room for one more.
    let (first_key, first) = cursor(u32::MAX - 1, 1001, 21, false, 0);
    assert!(budget.record_decode_cursor(first_key.clone(), first));
    let (second_key, second) = cursor(u32::MAX - 1, 1001, 22, false, 1);
    assert!(budget.record_decode_cursor(second_key.clone(), second));
    assert_eq!(budget.decode_liveness_probes(), 0);
    // A third cursor forces pressure: its own generation is never a
    // victim, so the one distinct candidate generation probes once
    // and victim selection reuses it.
    let (third_key, third) = cursor(u32::MAX - 2, 1002, 23, false, 2);
    assert!(budget.record_decode_cursor(third_key.clone(), third));
    assert_eq!(
        budget.decode_liveness_probes(),
        1,
        "one probe per distinct generation, reused across victim selection"
    );
    assert!(
        budget.decode_cursor(&first_key).is_none(),
        "the oldest dead generation reclaims first"
    );
    assert!(budget.decode_cursor(&third_key).is_some());
    // A fourth cursor reuses the cached generation and probes only
    // the new one.
    let (fourth_key, fourth) = cursor(u32::MAX - 3, 1003, 24, false, 3);
    assert!(budget.record_decode_cursor(fourth_key, fourth));
    assert_eq!(
        budget.decode_liveness_probes(),
        2,
        "each distinct generation probes once per pass"
    );
    assert!(
        budget.decode_cursor(&second_key).is_none(),
        "the oldest dead generation reclaims first"
    );
}
