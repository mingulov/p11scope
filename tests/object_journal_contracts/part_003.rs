
/// H8-D marker drop arms: every silent in-scope drop arm calls the scope
/// gap at its own site, not just somewhere in its root. The entry ABI
/// refusals, identity and START failures and untracked tail wrapper,
/// the return ABI refusal and missing START, and the four in-halves
/// lost-call arms (ordinary identity mismatch, ordinary ring loss, and
/// one object ring loss with settled removal in each object copy) each
/// name their arm; deleting any one call fails. Each copy's refused-base
/// output-loss arm instead runs the shared fault callback before output,
/// so it already refuses births. The halves keep their gaps in place.
/// E2/R2 are covered live; the fault-only object arms are another class.
#[test]
fn object_journal_marker_drop_arms_call_the_gap() {
    const GAP: &str = "p11_instance_scope_gap();";
    let source = std::fs::read_to_string("crates/ebpf/src/main.rs").expect("read BPF roots");
    // The release selector is checked independently for every marker call.
    // Keep the original local-arm bound after omitting only that selector.
    let lines: Vec<&str> = source
        .lines()
        .filter(|line| {
            !matches!(
                line.trim(),
                "#[cfg(p11scope_birth_marker)]"
                    | "#[cfg(any(p11scope_birth_marker, p11scope_journal_roots))]"
                    | "if JOURNAL || cfg!(p11scope_birth_marker) {"
            )
        })
        .collect();
    let entry_at = lines
        .iter()
        .position(|line| line.starts_with("fn p11_entry_impl"))
        .expect("entry impl");
    let return_at = lines
        .iter()
        .position(|line| line.starts_with("fn p11_return_impl"))
        .expect("return impl");
    let accounting_at = lines
        .iter()
        .position(|line| line.starts_with("struct ReturnAccounting"))
        .expect("return impl end");
    let ordinary_at = lines
        .iter()
        .position(|line| line.starts_with("fn ordinary_return("))
        .expect("ordinary half");
    let object_ordinary_at = lines
        .iter()
        .position(|line| line.starts_with("fn object_return_ordinary("))
        .expect("ordinary object half");
    let object_at = lines
        .iter()
        .position(|line| {
            line.starts_with("fn object_return<const JOURNAL: bool, Record: ReturnPayload>(")
        })
        .expect("object half");
    let fork_at = lines
        .iter()
        .position(|line| line.starts_with("pub extern \"C\" fn p11_link_fork_allowed"))
        .expect("halves end");
    let entry = &lines[entry_at..return_at];
    let returned = &lines[return_at..accounting_at];
    let ordinary = &lines[ordinary_at..object_ordinary_at];
    let object_ordinary = &lines[object_ordinary_at..object_at];
    let object = &lines[object_at..fork_at];
    // Each object copy holds its own reserve-failure ring-loss arm (gap
    // below) and its own refused-base output-loss arm (fault-covered,
    // no gap). The retire shapes differ per copy (owned vs journal
    // removal); both output closures share the block shape that bumps
    // the produced counter on a successful submit.
    for (name, body, retire, output) in [
        (
            "ordinary",
            object_ordinary,
            "preserve_refused_base(||owned_start_remove(&key,true).is_ok(),||unsafe{p11_object_fault()},",
            "||{letok=EVENTS.output::<EventRecord>(unsafe{&(*raw).base},0).is_ok();ifok{bump_produced(PRODUCED_EVENTS);}ok},",
        ),
        (
            "generic",
            object,
            "preserve_refused_base(||start_remove_for::<JOURNAL>(&key,true,JOURNAL_REASON_IDENTITY_REFUSED).is_ok(),||unsafe{p11_object_fault()},",
            "||{letok=EVENTS.output::<EventRecord>(unsafe{&(*raw).base},0).is_ok();ifok{bump_produced(PRODUCED_EVENTS);}ok},",
        ),
    ] {
        assert_eq!(
            body.iter()
                .filter(|line| line.contains("bump_evidence(EVIDENCE_RING_LOSS);"))
                .count(),
            2,
            "both {name} object ring-loss arms need their own birth-refusal accounting"
        );
        assert!(
            refused_base_ring_loss_is_fault_covered(&body.join("\n"), retire, output),
            "{name} refused-base loss must stay fault-covered"
        );
    }
    let refused_at = object
        .iter()
        .position(|line| line.trim() == "if !joined {")
        .expect("refused object continuity arm");
    let refused_ordinary_at = object_ordinary
        .iter()
        .position(|line| line.trim() == "if !joined {")
        .expect("refused ordinary-object continuity arm");
    // (region, arm anchor, expected arms, gap above the anchor).
    let arms: &[(&[&str], &str, usize, bool)] = &[
        (entry, "bump_evidence(EVIDENCE_ABI_REFUSALS);", 3, true),
        (
            entry,
            "bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES);",
            1,
            true,
        ),
        (entry, "if start_pointer.is_null() {", 1, false),
        (entry, "if tail_gap {", 1, false), // counted, no START or capture
        (returned, "bump_evidence(EVIDENCE_ABI_REFUSALS);", 1, true),
        (returned, "if start.is_null() {", 1, false),
        (
            ordinary,
            "bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES);",
            1,
            false,
        ),
        (ordinary, "bump_evidence(EVIDENCE_RING_LOSS);", 1, false),
        (
            &object_ordinary[..refused_ordinary_at],
            "bump_evidence(EVIDENCE_RING_LOSS);",
            1,
            false,
        ),
        (
            &object[..refused_at],
            "bump_evidence(EVIDENCE_RING_LOSS);",
            1,
            false,
        ),
    ];
    for (region, anchor, expected, above) in arms {
        let hits: Vec<usize> = region
            .iter()
            .enumerate()
            .filter(|(_, line)| line.trim().contains(anchor))
            .map(|(index, _)| index)
            .collect();
        assert_eq!(
            hits.len(),
            *expected,
            "expected {expected} {anchor} arms, found {}",
            hits.len()
        );
        for hit in hits {
            let window = if *above {
                &region[hit.saturating_sub(6)..hit]
            } else {
                &region[hit + 1..(hit + 7).min(region.len())]
            };
            assert!(
                window.iter().any(|line| line.contains(GAP)),
                "drop arm {anchor} must call the scope gap within six lines"
            );
        }
    }
}

fn refused_base_ring_loss_is_fault_covered(object: &str, fault: &str, output: &str) -> bool {
    let Some((_, refused)) = object.split_once("if !joined {") else {
        return false;
    };
    let Some((refused, _)) = refused.split_once("let tail =") else {
        return false;
    };
    let code: String = refused
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .flat_map(str::split_whitespace)
        .collect();
    let loss = "ifoutcome==RefusedBaseOutcome::OutputFailed{bump_evidence(EVIDENCE_RING_LOSS);}";
    match (
        code.find(fault),
        code.find(output),
        code.find("entry.discard(0);"),
        code.find(loss),
    ) {
        (Some(fault), Some(output), Some(discard), Some(loss)) => {
            fault < output
                && output < discard
                && discard < loss
                && code.matches("bump_evidence(EVIDENCE_RING_LOSS);").count() == 1
        }
        _ => false,
    }
}

#[test]
fn object_journal_refused_base_loss_stays_fault_covered() {
    use p11scope_ebpf_common::object_flow::{RefusedBaseOutcome, preserve_refused_base};

    let source = std::fs::read_to_string("crates/ebpf/src/main.rs").expect("read BPF roots");
    let (_, object_ordinary) = source
        .split_once("fn object_return_ordinary(")
        .expect("ordinary object half");
    let (object_ordinary, _) = object_ordinary
        .split_once("fn object_return<const JOURNAL: bool, Record: ReturnPayload>(")
        .expect("ordinary object half end");
    let (_, object) = source
        .split_once("fn object_return<const JOURNAL: bool, Record: ReturnPayload>(")
        .expect("object half");
    let (object, _) = object
        .split_once("pub extern \"C\" fn p11_link_fork_allowed")
        .expect("object half end");
    for (name, body, fault, output) in [
        (
            "ordinary copy",
            object_ordinary,
            "preserve_refused_base(||owned_start_remove(&key,true).is_ok(),||unsafe{p11_object_fault()},",
            "||{letok=EVENTS.output::<EventRecord>(unsafe{&(*raw).base},0).is_ok();ifok{bump_produced(PRODUCED_EVENTS);}ok},",
        ),
        (
            "generic copy",
            object,
            "preserve_refused_base(||start_remove_for::<JOURNAL>(&key,true,JOURNAL_REASON_IDENTITY_REFUSED).is_ok(),||unsafe{p11_object_fault()},",
            "||{letok=EVENTS.output::<EventRecord>(unsafe{&(*raw).base},0).is_ok();ifok{bump_produced(PRODUCED_EVENTS);}ok},",
        ),
    ] {
        assert!(
            refused_base_ring_loss_is_fault_covered(body, fault, output),
            "{name} refused-base loss must stay fault-covered"
        );
        for (before, after) in [
            ("|| unsafe { p11_object_fault() },", "|| {},"),
            (
                "RefusedBaseOutcome::OutputFailed",
                "RefusedBaseOutcome::Emitted",
            ),
            ("            bump_evidence(EVIDENCE_RING_LOSS);", ""),
        ] {
            let (head, refused) = body.split_once("if !joined {").expect("refused arm");
            assert!(
                refused.contains(before),
                "{name} mutant must change the refused arm"
            );
            let mutant = format!("{head}if !joined {{ {}", refused.replacen(before, after, 1));
            assert!(
                !refused_base_ring_loss_is_fault_covered(&mutant, fault, output),
                "{name}: the refused-base loss guard must reject mutation of {before}"
            );
        }
    }
    for (retired, emitted, expected) in [
        (false, false, RefusedBaseOutcome::RetirementFailed),
        (true, false, RefusedBaseOutcome::OutputFailed),
        (true, true, RefusedBaseOutcome::Emitted),
    ] {
        let calls = std::cell::RefCell::new(Vec::new());
        let actual = preserve_refused_base(
            || {
                calls.borrow_mut().push("retire");
                retired
            },
            || calls.borrow_mut().push("fault"),
            || {
                calls.borrow_mut().push("output");
                emitted
            },
        );
        assert_eq!(actual, expected);
        assert_eq!(
            calls.into_inner(),
            if retired {
                vec!["retire", "fault", "output"]
            } else {
                vec!["retire", "fault"]
            },
            "every refused base faults before output; failed retirement cannot output"
        );
    }
}

/// H8-D object ring-loss guard: the in-place scope gap runs only when
/// the START removal settled (`if !failed`), because the fault arm
/// above already refuses births when removal failed. Flipping the guard
/// to `if failed` loses the only birth-refusal signal on the settled
/// path; dropping it gaps spuriously on the fault path. This helper
/// checks the exact `bump -> cfg -> guard -> gap` block for one copy.
fn ring_loss_gap_guard_holds(body: &[&str], guard: &str) -> bool {
    const GAP: &str = "p11_instance_scope_gap();";
    const CFG: &str = "#[cfg(not(feature = \"counter-broad\"))]";
    let Some(bump_at) = body
        .iter()
        .position(|line| line.trim().contains("bump_evidence(EVIDENCE_RING_LOSS);"))
    else {
        return false;
    };
    let window = &body[bump_at + 1..(bump_at + 9).min(body.len())];
    let trimmed: Vec<&str> = window.iter().map(|line| line.trim()).collect();
    let (Some(cfg_at), Some(guard_at), Some(gap_at)) = (
        trimmed.iter().position(|line| *line == CFG),
        trimmed.iter().position(|line| *line == guard),
        window.iter().position(|line| line.contains(GAP)),
    ) else {
        return false;
    };
    cfg_at < guard_at
        && guard_at < gap_at
        && !trimmed
            .iter()
            .any(|line| *line == "if failed {" || line.starts_with("if failed "))
}

/// Both object copies keep the settled-only ring-loss gap: the
/// ordinary copy on the plain guard, the generic copy on the
/// journal-conjoined guard. Per-copy mutants (flipped guard, dropped
/// guard, dropped gap) fail the check.
#[test]
fn object_journal_object_ring_loss_gap_requires_settled_guard() {
    let source = std::fs::read_to_string("crates/ebpf/src/main.rs").expect("read BPF roots");
    let lines: Vec<&str> = source.lines().collect();
    let object_ordinary_at = lines
        .iter()
        .position(|line| line.starts_with("fn object_return_ordinary("))
        .expect("ordinary object half");
    let object_at = lines
        .iter()
        .position(|line| {
            line.starts_with("fn object_return<const JOURNAL: bool, Record: ReturnPayload>(")
        })
        .expect("object half");
    let fork_at = lines
        .iter()
        .position(|line| line.starts_with("pub extern \"C\" fn p11_link_fork_allowed"))
        .expect("halves end");
    // Each object copy gaps only on the settled path: the ordinary copy
    // on the plain `if !failed` guard, the generic copy on the
    // journal-conjoined guard. Per-copy mutants prove each pin is live:
    // flipping the copy's guard to `if failed`, dropping the guard, or
    // dropping the gap call must fail that copy's check.
    for (name, body, guard) in [
        (
            "ordinary copy",
            &lines[object_ordinary_at..object_at],
            "if !failed {",
        ),
        (
            "generic copy",
            &lines[object_at..fork_at],
            "if !failed && (JOURNAL || cfg!(p11scope_birth_marker)) {",
        ),
    ] {
        assert!(
            ring_loss_gap_guard_holds(body, guard),
            "{name} ring-loss arm must read bump -> cfg -> settled guard -> gap"
        );
        let joined = body.join("\n");
        let flipped = guard.replacen("!failed", "failed", 1);
        assert_ne!(flipped, guard, "{name} flipped guard must differ");
        for (mutant, what) in [
            (
                joined.replacen(guard, &flipped, 1),
                format!("{name} flipped guard `{flipped}`"),
            ),
            (
                joined
                    .lines()
                    .filter(|line| line.trim() != guard)
                    .collect::<Vec<_>>()
                    .join("\n"),
                format!("{name} dropped guard"),
            ),
            (
                joined
                    .lines()
                    .filter(|line| !line.contains("p11_instance_scope_gap();"))
                    .collect::<Vec<_>>()
                    .join("\n"),
                format!("{name} dropped gap call"),
            ),
        ] {
            assert_ne!(mutant, joined, "{what} must change the copy");
            let lines: Vec<&str> = mutant.lines().collect();
            assert!(
                !ring_loss_gap_guard_holds(&lines, guard),
                "{what} must fail the settled-guard check"
            );
        }
    }
}

/// H8-D birth marker wiring in release objects: a default FULL or P0
/// build's Detailed object carries the control map and both marker
/// bodies; a `=0` build carries none; inventory and counter objects
/// never carry them. Counter objects are checked when this build
/// produced them; every class present checks a nonzero object count,
/// so the test cannot pass with an empty selection.
#[test]
fn object_journal_release_birth_marker_wiring_matches_build() {
    const MAP: &str = "JOURNAL_MARKER_CTL";
    const GLOBALS: [&str; 2] = ["p11_instance_exec_birth", "p11_instance_scope_gap"];
    let wired = expected_marker_enabled();
    let object =
        aya_obj::Object::parse(p11scope::EBPF_OBJECT).expect("parse release Detailed object");
    assert_eq!(
        object.maps.contains_key(MAP),
        wired,
        "the release Detailed object must carry the marker map exactly when the build selects it"
    );
    for name in GLOBALS {
        assert_eq!(
            object
                .functions
                .values()
                .any(|function| function.name == name),
            wired,
            "the release Detailed object must carry {name} exactly when the build selects it"
        );
    }
    let mut others: Vec<(&str, &[u8])> = vec![
        ("inventory", p11scope::EBPF_INVENTORY_OBJECT),
        ("inventory-callers", p11scope::EBPF_INVENTORY_CALLERS_OBJECT),
    ];
    for (name, bytes) in [
        ("counter-counts", p11scope::EBPF_COUNTER_COUNTS_OBJECT),
        (
            "counter-timestamps",
            p11scope::EBPF_COUNTER_TIMESTAMPS_OBJECT,
        ),
        ("counter-latency", p11scope::EBPF_COUNTER_LATENCY_OBJECT),
    ] {
        if !bytes.is_empty() {
            others.push((name, bytes));
        }
    }
    let mut artifact_bodies: Vec<Vec<u8>> = Vec::new();
    if option_env!("P11SCOPE_COUNTER_ARTIFACTS") == Some("1") {
        for name in [
            "p11scope-ebpf-counter-counts",
            "p11scope-ebpf-counter-timestamps",
            "p11scope-ebpf-counter-latency",
        ] {
            let path = std::path::Path::new(env!("OUT_DIR"))
                .join("counter-artifacts")
                .join(name);
            artifact_bodies.push(std::fs::read(&path).unwrap_or_else(|_| {
                panic!("requested counter artifact is absent: {}", path.display())
            }));
        }
    }
    for (index, bytes) in artifact_bodies.iter().enumerate() {
        others.push((
            [
                "counter-counts-artifact",
                "counter-timestamps-artifact",
                "counter-latency-artifact",
            ][index],
            bytes.as_slice(),
        ));
    }
    assert!(
        others.len() >= 2,
        "the inventory class checks two objects, so the test cannot pass with an empty selection"
    );
    for (name, bytes) in others {
        let object = aya_obj::Object::parse(bytes).expect("parse release object");
        assert!(
            !object.maps.contains_key(MAP),
            "{name} must not allocate the marker control map"
        );
        for global in GLOBALS {
            assert!(
                !object
                    .functions
                    .values()
                    .any(|function| function.name == global),
                "{name} must not retain {global}"
            );
        }
    }
}

#[test]
fn object_journal_marker_wired_detailed_only() {
    const MARKER_MAP: &str = "JOURNAL_MARKER_CTL";
    const MARKER_GLOBALS: [&str; 2] = ["p11_instance_exec_birth", "p11_instance_scope_gap"];
    const TRANSACTION_SYMBOLS: [&str; 4] = [
        "JOURNAL_START",
        "journal_thread",
        "journal_sequence",
        "object_journal",
    ];
    let counter_requested = match option_env!("P11SCOPE_COUNTER_ARTIFACTS") {
        None | Some("0") => false,
        Some("1") => true,
        other => panic!("malformed private counter artifact request {other:?}"),
    };
    assert_eq!(
        counter_requested,
        match env!("P11SCOPE_COUNTER_ARTIFACTS_ENABLED") {
            "0" => false,
            "1" => true,
            other => panic!("invalid private counter artifact selection {other:?}"),
        },
        "the emitted counter set must follow this compilation"
    );
    let mut counter_bodies = Vec::new();
    if counter_requested {
        for name in [
            "p11scope-ebpf-counter-counts",
            "p11scope-ebpf-counter-timestamps",
            "p11scope-ebpf-counter-latency",
        ] {
            let path = std::path::Path::new(env!("OUT_DIR"))
                .join("counter-artifacts")
                .join(name);
            counter_bodies.push(std::fs::read(&path).unwrap());
        }
    }
    let detailed: Vec<(&str, &[u8])> = vec![("p11scope-ebpf", p11scope::EBPF_OBJECT)];
    let inventory: Vec<(&str, &[u8])> = vec![
        ("p11scope-ebpf-inventory", p11scope::EBPF_INVENTORY_OBJECT),
        (
            "p11scope-ebpf-inventory-callers",
            p11scope::EBPF_INVENTORY_CALLERS_OBJECT,
        ),
    ];
    let counter: Vec<(&str, &[u8])> = counter_bodies
        .iter()
        .enumerate()
        .map(|(index, body)| {
            (
                [
                    "p11scope-ebpf-counter-counts",
                    "p11scope-ebpf-counter-timestamps",
                    "p11scope-ebpf-counter-latency",
                ][index],
                body.as_slice(),
            )
        })
        .collect();
    assert_eq!(detailed.len(), 1, "the Detailed class checks one object");
    assert_eq!(inventory.len(), 2, "the inventory class checks two objects");
    assert_eq!(
        counter.len(),
        if counter_requested { 3 } else { 0 },
        "the counter class checks every built counter object"
    );
    for (class, objects, wired) in [
        ("detailed", detailed.as_slice(), cfg!(p11scope_birth_marker)),
        ("inventory", inventory.as_slice(), false),
        ("counter", counter.as_slice(), false),
    ] {
        for (name, bytes) in objects {
            let object = aya_obj::Object::parse(bytes).expect("parse built object");
            assert_eq!(
                object.maps.contains_key(MARKER_MAP),
                wired,
                "{class} {name} marker map"
            );
            for global in MARKER_GLOBALS {
                assert_eq!(
                    object
                        .functions
                        .values()
                        .any(|function| function.name == global),
                    wired,
                    "{class} {name} {global}"
                );
            }
            let symbols: Vec<&str> = object
                .maps
                .keys()
                .map(String::as_str)
                .chain(
                    object
                        .functions
                        .values()
                        .map(|function| function.name.as_str()),
                )
                .collect();
            for symbol in TRANSACTION_SYMBOLS {
                assert!(
                    !symbols.iter().any(|candidate| candidate.contains(symbol)),
                    "{class} {name} carries transaction symbol {symbol}"
                );
            }
        }
    }
}

/// P0 journal attribute capture: the journal ELF carries attribute-read
/// paths exactly when the Detailed object does (FULL wires both, P0 stubs
/// both). The journal half runs the same object-capture reachability rule
/// with journal roots; the flipped flag must fail on the same ELF, proving
/// the check is live rather than vacuous.
#[test]
fn object_journal_elf_matches_detailed_attribute_capture() {
    if !expected_journal_selected() {
        eprintln!(
            "journal not selected in this build (P11SCOPE_JOURNAL=0, or a SMALL, \
             unsafe, proof or counter build): no journal ELF to compare"
        );
        return;
    }
    let journal = std::path::Path::new(env!("OUT_DIR")).join("journal-v1/p11scope-ebpf-journal-v1");
    assert!(
        journal.is_file(),
        "expected production journal ELF is absent: build-selection interface gap: {}",
        journal.display()
    );
    let directory = tempfile::tempdir().expect("temporary detailed object");
    let detailed = directory.path().join("p11scope-ebpf");
    std::fs::write(&detailed, p11scope::EBPF_OBJECT).expect("write embedded detailed object");
    let output = std::process::Command::new("python3")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env("P11SCOPE_OBJECT_CAPTURE_OBJECT", &detailed)
        .env("P11SCOPE_OBJECT_CAPTURE_JOURNAL_OBJECT", &journal)
        .env(
            "P11SCOPE_OBJECT_CAPTURE_FULL",
            if cfg!(feature = "stub-object-attributes") {
                "0"
            } else {
                "1"
            },
        )
        .args([
            "-I",
            "tests/python/test_bpf_map_defs.py",
            "ObjectCaptureGlobalsTests.test_object_capture_journal_elf_matches_detailed_capture",
        ])
        .output()
        .expect("run actual journal capture reachability proof");
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success(), "journal capture globals: {report}");
    assert!(report.contains("Ran 1 test"), "zero selection: {report}");
    assert!(
        !report.contains("skipped"),
        "skipped journal proof: {report}"
    );
}

/// Slot-sized map equality behind the profile pin: STATS, RV_COUNTS,
/// START and SLOT_FILE carry identical shapes in both ELFs.
fn slot_maps_match(
    detailed: &std::collections::HashMap<String, aya_obj::Map>,
    journal: &std::collections::HashMap<String, aya_obj::Map>,
) -> bool {
    ["STATS", "RV_COUNTS", "START", "SLOT_FILE"]
        .iter()
        .all(|name| match (detailed.get(*name), journal.get(*name)) {
            (Some(left), Some(right)) => {
                (
                    left.map_type(),
                    left.key_size(),
                    left.value_size(),
                    left.max_entries(),
                    left.map_flags(),
                ) == (
                    right.map_type(),
                    right.key_size(),
                    right.value_size(),
                    right.max_entries(),
                    right.map_flags(),
                )
            }
            _ => false,
        })
}

/// Slot-profile pin: the production journal object is a Detailed object
/// at the build's own slot profile, so its slot-sized maps match the
/// Detailed ELF exactly, at this build's absolute profile sizes. A 512
/// journal under a wide host would shed slots silently at the shared
/// entry bound, so the tamper twin below must mismatch on the same
/// ELFs, proving the comparison is live rather than vacuous.
#[test]
fn object_journal_slot_maps_match_detailed_profile() {
    if !expected_journal_selected() {
        eprintln!(
            "journal not selected in this build (P11SCOPE_JOURNAL=0, or a SMALL, \
             unsafe, proof or counter build): no journal ELF to compare"
        );
        return;
    }
    let out = std::path::Path::new(env!("OUT_DIR"));
    let detailed = std::fs::read(out.join("p11scope-ebpf")).expect("read Detailed ELF");
    let journal = std::fs::read(out.join("journal-v1/p11scope-ebpf-journal-v1"))
        .expect("read production journal ELF");
    let detailed = aya_obj::Object::parse(&detailed).expect("parse Detailed ELF");
    let journal = aya_obj::Object::parse(&journal).expect("parse journal ELF");
    assert!(
        slot_maps_match(&detailed.maps, &journal.maps),
        "journal slot maps differ from the Detailed profile"
    );
    assert_eq!(
        journal.maps["STATS"].max_entries(),
        p11scope_ebpf_common::MAX_SLOTS
    );
    assert_eq!(
        journal.maps["RV_COUNTS"].max_entries(),
        p11scope_ebpf_common::RV_ENTRIES
    );
    let mut tampered = journal.maps.clone();
    let aya_obj::Map::Legacy(stats) = tampered.get_mut("STATS").expect("journal STATS") else {
        panic!("journal STATS is not a legacy map");
    };
    stats.def.max_entries += 1;
    assert!(
        !slot_maps_match(&detailed.maps, &tampered),
        "a one-entry STATS drift must mismatch"
    );
    let mut tampered_slot = journal.maps.clone();
    let stats = tampered_slot.get("STATS").expect("journal STATS").clone();
    // SLOT_FILE is BTF-defined, whose shape fields stay immutable through
    // aya-obj, so the drift twin swaps in a differently-shaped map instead
    // of bumping max_entries in place like the STATS twin above.
    tampered_slot.insert("SLOT_FILE".to_string(), stats);
    assert!(
        !slot_maps_match(&detailed.maps, &tampered_slot),
        "a SLOT_FILE shape drift must mismatch"
    );
}

/// Journal/marker inventory policy: the pure-policy
/// `JournalMarkerInventoryTests` cases (marker presence, wide
/// requirement, variant forbids, journal accept/refusals, wide
/// journal accept/width refusals, wide-P0 accept/FULL-program
/// refusals) and the six
/// `PolicyInventoryVariantTests` cases (default/wide/mixed policy
/// accepts, cross-width and unknown-variant refusals, CLI
/// unknown-variant refusal) run here by name on every flavor,
/// beside the release-marker twin in `bpf_map_contracts`.
#[test]
fn object_journal_variant_inventory_policy_cases_are_driven() {
    let output = std::process::Command::new("python3")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args([
            "-I",
            "tests/python/test_bpf_map_defs.py",
            "JournalMarkerInventoryTests.test_release_detailed_marker_presence_accepts",
            "JournalMarkerInventoryTests.test_release_wide_variant_requires_marker",
            "JournalMarkerInventoryTests.test_release_diagnostic_and_wide_variants_forbid_marker",
            "JournalMarkerInventoryTests.test_journal_variant_accepts_frozen_inventory",
            "JournalMarkerInventoryTests.test_journal_variant_requires_birth_gap_and_map",
            "JournalMarkerInventoryTests.test_journal_variant_refuses_inventory_map_and_drift",
            "JournalMarkerInventoryTests.test_journal_wide_variant_accepts_frozen_inventory",
            "JournalMarkerInventoryTests.test_journal_width_mismatch_refused",
            "JournalMarkerInventoryTests.test_journal_wide_p0_variant_accepts_frozen_inventory",
            "JournalMarkerInventoryTests.test_journal_wide_p0_variant_refuses_full_programs",
            "PolicyInventoryVariantTests.test_default_policy_accepts",
            "PolicyInventoryVariantTests.test_wide_policy_accepts",
            "PolicyInventoryVariantTests.test_mixed_p0_policy_accepts",
            "PolicyInventoryVariantTests.test_cross_width_policy_refused",
            "PolicyInventoryVariantTests.test_unknown_policy_variant_refused",
            "PolicyInventoryVariantTests.test_cli_unknown_policy_variant_refused",
        ])
        .output()
        .expect("run journal variant inventory policy cases");
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success(),
        "journal variant inventory: {report}"
    );
    assert!(report.contains("Ran 16 tests"), "zero selection: {report}");
    assert!(report.contains("\nOK\n"), "skipped journal proof: {report}");
}

/// Journal-roots discipline: the Detailed object refuses journal
/// entry/return roots (its capture rule runs under Detailed roots
/// only), on every flavor, from the embedded object.
#[test]
fn object_journal_roots_require_journal_programs_is_driven() {
    let directory = tempfile::tempdir().expect("temporary detailed object");
    let detailed = directory.path().join("p11scope-ebpf");
    std::fs::write(&detailed, p11scope::EBPF_OBJECT).expect("write embedded detailed object");
    let output = std::process::Command::new("python3")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env("P11SCOPE_OBJECT_CAPTURE_OBJECT", &detailed)
        .args([
            "-I",
            "tests/python/test_bpf_map_defs.py",
            "ObjectCaptureGlobalsTests.test_object_capture_journal_roots_require_journal_programs",
        ])
        .output()
        .expect("run journal-roots discipline proof");
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success(),
        "journal roots discipline: {report}"
    );
    assert!(report.contains("Ran 1 test"), "zero selection: {report}");
    assert!(
        !report.contains("skipped"),
        "skipped journal proof: {report}"
    );
}

/// Release seal: a caller-set `P11SCOPE_JOURNAL=0` or
/// `P11SCOPE_BIRTH_MARKER=0` cannot change the official bytes. The
/// sealed-environment allowlist names neither switch, and the
/// release-driver fixture proves both are stripped from the sealed
/// child when planted.
#[test]
fn object_journal_release_seal_strips_caller_switches() {
    let release = std::fs::read_to_string("scripts/build-release.sh").expect("read release driver");
    let environment = release
        .split_once("\nRECEIPT_SEALED_ENVIRONMENT='")
        .expect("sealed-environment allowlist")
        .1
        .split_once('\'')
        .expect("sealed-environment end")
        .0;
    for switch in ["P11SCOPE_JOURNAL", "P11SCOPE_BIRTH_MARKER"] {
        assert!(
            !environment.lines().any(|line| line.trim() == switch),
            "the sealed environment must not pass {switch} through"
        );
    }
    const DRIVER: &str = r#"
import runpy
import tempfile
from pathlib import Path
native = runpy.run_path("tests/fixtures/release-seal/fixture.py")
with tempfile.TemporaryDirectory(prefix="p11scope-release-seal-journal-") as base:
    fixture = native["ReleaseSealFixture"](
        Path(base) / "case", native["Task11FixtureOptions"]()
    )
    run = fixture.run_to_sudo_probe(
        {"P11SCOPE_JOURNAL": "0", "P11SCOPE_BIRTH_MARKER": "0"}
    )
    assert run.output.returncode == 77, run.output.stderr
    dumped = run.environment_dump.read_text()
    assert "P11SCOPE_JOURNAL=" not in dumped, dumped
    assert "P11SCOPE_BIRTH_MARKER=" not in dumped, dumped
    print("caller journal switches stripped")
"#;
    let output = std::process::Command::new("python3")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["-I", "-c", DRIVER])
        .output()
        .expect("run release-seal switch stripping proof");
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success(),
        "release seal strips caller switches: {report}"
    );
    assert!(
        report.contains("caller journal switches stripped"),
        "zero selection: {report}"
    );
}
