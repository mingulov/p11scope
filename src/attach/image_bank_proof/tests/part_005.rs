
#[test]
fn n7_ledger_conserves_all_burns() {
    // N7's ledger is the same conservation sum as N6's: it must
    // count every per-cause bucket on both banks, not just the
    // task-storage creation failures.
    let source = crate::test_support::split_sources::read("src/attach/image_bank_proof.rs");
    let start = source
        .find("fn privileged_image_bank_cut_262145th_leader_in_b")
        .expect("N7 present");
    let tail = source[start..]
        .find("fn privileged_image_bank_concurrent_cut_counts_once")
        .expect("N7 end");
    let body = &source[start..start + tail];
    assert!(
        body.contains("ledger_with_all_burns"),
        "N7 conserves over every counted burn"
    );
    assert!(
        body.contains("P11_BANK_ADMISSION_FAILURES"),
        "N7 prints its admission-failure lines"
    );
    assert!(
        body.contains("bank=A") && body.contains("bank=B"),
        "N7 prints both banks"
    );
}

#[test]
fn proof_slot_roots_keep_kernel_stack() {
    // Entry slots carry ~370-byte frames (N3); on 6.13+ they take
    // the shared per-CPU private stack unless they issue a tail
    // call of their own, and a same-CPU preemption then clobbers
    // keys and rows (host-only N6 262143/262144 flake). Both slot
    // roots must opt out through STACK_GUARD: each driver loads
    // them once with its backend's attach type (the
    // template_second precedent: one program, one type per map
    // instance).
    let source = crate::test_support::split_sources::read("crates/ebpf/src/image_bank_proof.rs");
    let entry_a = source
        .find("pub fn p11_bank_entry_a")
        .expect("entry_a present");
    let entry_b = source
        .find("pub fn p11_bank_entry_b")
        .expect("entry_b present");
    let ret = source
        .find("pub fn p11_bank_return")
        .expect("return present");
    assert!(
        source[entry_a..entry_b].contains("keep_endpoint_stack"),
        "entry_a keeps the kernel stack"
    );
    assert!(
        source[entry_b..ret].contains("keep_endpoint_stack"),
        "entry_b keeps the kernel stack"
    );
}

/// Map names reachable from a root: its own references plus every
/// transitively reachable callee's (the checker's census shape).
fn reachable_maps(
    root: &str,
    edges: &HashMap<String, Vec<String>>,
    maps: &HashMap<String, Vec<String>>,
) -> HashSet<String> {
    let mut seen = HashSet::new();
    let mut pending = vec![root.to_string()];
    let mut touched = HashSet::new();
    while let Some(next) = pending.pop() {
        if !seen.insert(next.clone()) {
            continue;
        }
        touched.extend(maps.get(&next).cloned().unwrap_or_default());
        pending.extend(edges.get(&next).cloned().unwrap_or_default());
    }
    touched
}

/// Body of `name` up to (not including) the `end` marker.
fn fn_body_between(source: &str, name: &str, end: &str) -> String {
    let start = source
        .find(name)
        .unwrap_or_else(|| panic!("{name} present"));
    let tail = source[start..]
        .find(end)
        .unwrap_or_else(|| panic!("{name} end"));
    source[start..start + tail].to_string()
}

#[test]
fn reclaim_clears_only_the_arrays_install_sets() {
    // install_slot sets this driver's one owner array plus the birth
    // array; the other backend's array never holds the slot, so a
    // reclaim that deletes it fails ENOENT in every reclaiming cell.
    let source = crate::test_support::split_sources::read("src/attach/image_bank_proof.rs");
    let reclaim = fn_body_between(
        source,
        "    pub fn reclaim(",
        "    /// Attach the entry dispatcher",
    );
    assert!(
        reclaim.contains("self.owner_array()"),
        "reclaim clears the driver's owner array"
    );
    assert!(
        reclaim.contains("\"BANK_PROGS_BIRTH\""),
        "reclaim clears the birth array"
    );
    for array in ["\"BANK_PROGS_SINGLES\"", "\"BANK_PROGS_MULTI\""] {
        assert!(
            !reclaim.contains(array),
            "reclaim must not clear {array} by name: only the owner array was set"
        );
    }
    // The helper names the same array per backend as install_slot.
    let helper = fn_body_between(source, "    fn owner_array(", "    fn install_slot(");
    let install = fn_body_between(source, "    fn install_slot(", "/// Re-install");
    for arm in [
        "Backend::Singles => \"BANK_PROGS_SINGLES\"",
        "Backend::Multi => \"BANK_PROGS_MULTI\"",
    ] {
        assert!(helper.contains(arm), "owner_array maps {arm}");
        assert!(install.contains(arm), "install_slot maps {arm}");
    }
}

#[test]
fn lingering_ids_reports_exactly_the_live_watched_objects() {
    let watched = vec![
        ("TASK_COOKIE".to_string(), 2263u32),
        ("TAIL_CALLS".to_string(), 2261u32),
        ("p11_bank_entry_a".to_string(), 101u32),
    ];
    let live: HashSet<u32> = [2261, 999].into_iter().collect();
    assert_eq!(
        lingering_ids(&watched, &live),
        vec![("TAIL_CALLS".to_string(), 2261u32)],
        "one leaked array is reported by name and id"
    );
    let live: HashSet<u32> = [999].into_iter().collect();
    assert!(
        lingering_ids(&watched, &live).is_empty(),
        "a fully reclaimed load lingers nothing"
    );
    assert!(
        lingering_ids(&[], &live).is_empty(),
        "an empty watch reports nothing"
    );
}

#[test]
fn bank_load_objects_enumerates_every_loaded_program() {
    // A hardcoded [entry, birth] program census silently unwatches
    // a third program loaded into the censused bank load (e.g. a
    // future load_query_slot caller before the census). The census
    // must enumerate every loaded program with the
    // activation-test pattern (programs() + info(), skipping
    // NotLoaded) and pin the loaded set to exactly the slot's two
    // bank programs, so an extra program fails loudly.
    let source = crate::test_support::split_sources::read("src/attach/image_bank_proof.rs");
    let body = fn_body_between(
        source,
        "    pub fn bank_load_objects(",
        "    /// Memlock bytes for the shared proof maps",
    );
    assert!(
        body.contains("load.bpf.programs()"),
        "the program census enumerates every program in the load"
    );
    assert!(
        body.contains("NotLoaded"),
        "the program census skips programs the load never loaded"
    );
    assert!(
        body.contains("entry_prog(slot)") && body.contains("birth_prog(slot)"),
        "the program census still pins the slot's two bank programs"
    );
    assert!(
        body.contains("Self::check_bank_program_set("),
        "the census wires the loaded set through the two-program pin"
    );
}

#[test]
fn bank_program_set_pins_exactly_entry_and_birth() {
    let entry_a = "p11_bank_entry_a".to_string();
    let birth_a = "p11_bank_birth_a".to_string();
    BankProofDriver::check_bank_program_set(0, &[entry_a.clone(), birth_a.clone()])
        .expect("exactly entry+birth passes");
    BankProofDriver::check_bank_program_set(0, &[birth_a.clone(), entry_a.clone()])
        .expect("program order is irrelevant");
    assert!(
        BankProofDriver::check_bank_program_set(
            0,
            &[
                entry_a.clone(),
                birth_a.clone(),
                "p11_bank_query_cover".to_string()
            ]
        )
        .is_err(),
        "a third loaded program fails the census"
    );
    assert!(
        BankProofDriver::check_bank_program_set(0, std::slice::from_ref(&entry_a)).is_err(),
        "a missing birth program fails the census"
    );
    assert!(
        BankProofDriver::check_bank_program_set(
            0,
            &[
                "p11_bank_entry_b".to_string(),
                "p11_bank_birth_b".to_string()
            ]
        )
        .is_err(),
        "the wrong slot's programs fail the census"
    );
}

#[test]
fn proof_slot_entry_loads_keep_one_attach_type_per_array() {
    // Since CVE-2025-40123 a program array keeps its first
    // program's expected attach type and refuses callers with a
    // different one after verification (EINVAL, not a verifier
    // refusal). The slot roots reference STACK_GUARD, so loading
    // one entry both plain and multi in one map instance fails
    // every cell in setup; each install flow must load each
    // entry with exactly one attach type.
    let bytes = super::proof_object_bytes().expect("proof object present");
    let edges = super::call_edges(&bytes).expect("call edges");
    let maps = super::map_edges(&bytes).expect("map edges");
    let arrays = super::program_array_maps(&bytes).expect("program arrays");
    for known in [
        "TAIL_CALLS",
        "STACK_GUARD",
        "BANK_PROGS_SINGLES",
        "BANK_PROGS_MULTI",
        "BANK_PROGS_BIRTH",
    ] {
        assert!(
            arrays.contains(known),
            "proof object keeps its {known} program array"
        );
    }
    let mut entry_arrays = HashSet::new();
    for root in ["p11_bank_entry_a", "p11_bank_entry_b"] {
        let touched = reachable_maps(root, &edges, &maps);
        let markers: Vec<&String> = touched
            .iter()
            .filter(|name| name.starts_with('!'))
            .collect();
        assert!(
            markers.is_empty(),
            "{root} has unresolvable map references: {markers:?}"
        );
        assert!(
            touched.contains("STACK_GUARD"),
            "{root} keeps the kernel stack through STACK_GUARD"
        );
        entry_arrays.extend(touched.into_iter().filter(|name| arrays.contains(name)));
    }
    assert!(
        !entry_arrays.is_empty(),
        "slot entries reference at least one program array"
    );
    // Install-flow load types from the load paths the cells take.
    let source = crate::test_support::split_sources::read("src/attach/image_bank_proof.rs");
    let bank_body = fn_body_between(source, "fn load_bank_progs", "fn install_slot");
    let install_body = fn_body_between(source, "fn install_slot", "/// Re-install");
    let mut cursor = 0;
    let mut ops = Vec::new();
    while let Some((at, op)) = ["entry.unload()", "entry.load_multi()", "entry.load()"]
        .iter()
        .filter_map(|op| {
            install_body[cursor..]
                .find(op)
                .map(|rel| (cursor + rel, *op))
        })
        .min()
    {
        ops.push(op);
        cursor = at + op.len();
    }
    if ops.is_empty() {
        // Pure install: the single entry load in load_bank_progs
        // selects the driver's backend type, so each flow loads
        // one type per array.
        assert!(
            bank_body.contains("Backend::Multi") && bank_body.contains("backend"),
            "load_bank_progs selects the entry load by backend"
        );
        assert_eq!(
            bank_body.matches("entry.load()").count(),
            1,
            "load_bank_progs loads the entry plain once (Singles arm)"
        );
        assert_eq!(
            bank_body.matches("entry.load_multi()").count(),
            1,
            "load_bank_progs loads the entry multi once (Multi arm)"
        );
        return;
    }
    // Reload shape: simulate the entry's loaded type over the
    // install flow and fail on the second attach type.
    let mut types = HashSet::new();
    if bank_body.contains("entry.load_multi()") {
        types.insert("multi");
    }
    if bank_body.contains("entry.load()") {
        types.insert("plain");
    }
    let mut loaded = types.iter().next().copied();
    for op in &ops {
        if *op == "entry.unload()" {
            loaded = None;
        } else if op.contains("multi") {
            loaded = Some("multi");
            types.insert("multi");
        } else {
            loaded = Some("plain");
            types.insert("plain");
        }
    }
    let _ = loaded;
    assert!(
        types.len() <= 1,
        "slot entries take {} attach types in one install flow while referencing program arrays {entry_arrays:?}: initial={} install ops={ops:?}",
        types.len(),
        if bank_body.contains("entry.load_multi()") {
            "multi"
        } else {
            "plain"
        },
    );
}

#[test]
fn proof_owner_arrays_pair_callers_with_matching_targets() {
    // Owner-array census: each BANK_PROGS_* array has exactly one
    // caller root, pure targets touch no program array, and the
    // install paths complete every array. Jointly with the
    // single-type entry loads, each array keeps one expected
    // attach type in every load flow (Singles/Multi cells and
    // both verifier_stats loaders, which never install).
    let bytes = super::proof_object_bytes().expect("proof object present");
    let edges = super::call_edges(&bytes).expect("call edges");
    let maps = super::map_edges(&bytes).expect("map edges");
    let arrays = super::program_array_maps(&bytes).expect("program arrays");
    let mut callers: HashMap<String, HashSet<String>> = HashMap::new();
    for root in super::PROOF_ROOTS {
        let touched = reachable_maps(root, &edges, &maps);
        let markers: Vec<&String> = touched
            .iter()
            .filter(|name| name.starts_with('!'))
            .collect();
        assert!(
            markers.is_empty(),
            "{root} has unresolvable map references: {markers:?}"
        );
        assert!(
            !touched.contains("TAIL_CALLS"),
            "{root} must not reference TAIL_CALLS (plain-owned by product interface programs)"
        );
        for array in ["BANK_PROGS_SINGLES", "BANK_PROGS_MULTI", "BANK_PROGS_BIRTH"] {
            if touched.contains(array) {
                callers
                    .entry(array.to_string())
                    .or_default()
                    .insert(root.to_string());
            }
        }
    }
    for (array, caller) in [
        ("BANK_PROGS_SINGLES", "p11_bank_disp_enter"),
        ("BANK_PROGS_MULTI", "p11_bank_disp_enter_multi"),
        ("BANK_PROGS_BIRTH", "p11_bank_disp_birth"),
    ] {
        assert_eq!(
            callers.get(array).cloned().unwrap_or_default(),
            HashSet::from([caller.to_string()]),
            "{array} has exactly one caller root"
        );
    }
    for root in [
        "p11_bank_entry_a",
        "p11_bank_entry_b",
        "p11_bank_birth_a",
        "p11_bank_birth_b",
        "p11_bank_return",
        "p11_bank_ref_entry",
    ] {
        let touched = reachable_maps(root, &edges, &maps);
        let array_refs: Vec<&String> = touched
            .iter()
            .filter(|name| arrays.contains(*name))
            .collect();
        if root.starts_with("p11_bank_entry_") {
            assert!(
                array_refs.iter().all(|name| name.as_str() != "TAIL_CALLS")
                    && !array_refs
                        .iter()
                        .any(|name| name.starts_with("BANK_PROGS_")),
                "{root} is an owner-array target, not a caller: {array_refs:?}"
            );
        } else {
            assert!(
                array_refs.is_empty(),
                "{root} references no program array, else it joins the attach-type census: {array_refs:?}"
            );
        }
    }
    // Every program the cells load is in the census.
    let source = crate::test_support::split_sources::read("src/attach/image_bank_proof.rs");
    let mut loaded = HashSet::new();
    let mut rest = source;
    while let Some(at) = rest.find("program_mut(\"") {
        rest = &rest[at + 13..];
        let end = rest.find('"').expect("program name closes");
        loaded.insert(rest[..end].to_string());
        rest = &rest[end..];
    }
    assert!(
        source.contains("program_mut(Self::entry_prog(slot))"),
        "bank loads resolve the entry through entry_prog"
    );
    assert!(
        source.contains("program_mut(Self::birth_prog(slot))"),
        "bank loads resolve the birth program through birth_prog"
    );
    for (helper, end, names) in [
        (
            "fn entry_prog",
            "fn birth_prog",
            ["p11_bank_entry_a", "p11_bank_entry_b"],
        ),
        (
            "fn birth_prog",
            "/// Load a bank's slot programs",
            ["p11_bank_birth_a", "p11_bank_birth_b"],
        ),
    ] {
        let body = fn_body_between(source, helper, end);
        for name in names {
            assert!(body.contains(name), "{helper} resolves {name}");
            loaded.insert(name.to_string());
        }
    }
    let roots: HashSet<String> = super::PROOF_ROOTS.iter().map(ToString::to_string).collect();
    // load_one_root resolves its program through a variable, so
    // its call sites join the census by name.
    for site in [
        "load_one_root(&mut bpf, root, false)",
        "load_one_root(&mut multi_bpf, \"p11_bank_disp_enter_multi\", true)",
        "load_one_root(&mut default_bpf, \"p11_entry\", false)",
        "load_one_root(&mut default_bpf, \"p11_entry_ia32\", false)",
    ] {
        assert!(source.contains(site), "census covers call site {site}");
    }
    for name in ["p11_bank_disp_enter_multi", "p11_entry", "p11_entry_ia32"] {
        loaded.insert(name.to_string());
    }
    for name in &loaded {
        assert!(
            roots.contains(name) || ["p11_entry", "p11_entry_ia32"].contains(&name.as_str()),
            "loaded program {name} joins the census"
        );
    }
    for root in super::PROOF_ROOTS {
        assert!(loaded.contains(root), "census covers loaded root {root}");
    }
    // Install completeness: install_slot names and sets every
    // owner array.
    let install_body = fn_body_between(source, "fn install_slot", "/// Re-install");
    for array in ["BANK_PROGS_SINGLES", "BANK_PROGS_MULTI", "BANK_PROGS_BIRTH"] {
        let at = install_body
            .find(array)
            .unwrap_or_else(|| panic!("install_slot installs {array}"));
        assert!(
            install_body[at..]
                .find("programs.set(")
                .is_some_and(|rel| rel < 400),
            "install_slot sets {array}"
        );
    }
    // The verifier_stats loaders carry callers only and never
    // install targets.
    let stats_body = fn_body_between(
        source,
        "fn privileged_image_bank_verifier_stats",
        "fn privileged_image_bank_exhaustion_262144_then_quota",
    );
    assert!(
        !stats_body.contains("install_slot")
            && !stats_body.contains("load_bank_progs(")
            && !stats_body.contains(".prepare(")
            && !stats_body.contains(".reinstall("),
        "verifier_stats loads programs but installs nothing"
    );
    assert_eq!(
        stats_body.matches("stats_loader(&bytes)").count(),
        2,
        "verifier_stats splits plain and multi loads across fresh loaders"
    );
    // Dispatcher attach arms: plain Singles loads beside the
    // pinned multi loads.
    let entry_body = fn_body_between(source, "pub fn attach_entry", "pub fn attach_ref");
    assert_eq!(
        entry_body.matches("probe.load()").count(),
        1,
        "attach_entry loads the Singles dispatcher plain"
    );
    assert_eq!(
        entry_body.matches("ret.load()").count(),
        1,
        "attach_entry loads the Singles return plain"
    );
}

#[test]
fn proof_object_override_selects_explicit_path() {
    // A pre-fix control carries its own object: an explicit
    // non-empty override wins, unset/empty falls back to the
    // baked OUT_DIR object.
    let explicit = super::resolve_proof_object_path(Some("/tmp/pinned-proof-object"));
    assert_eq!(
        explicit,
        PathBuf::from("/tmp/pinned-proof-object"),
        "explicit override wins"
    );
    for unset in [None, Some("")] {
        let path = super::resolve_proof_object_path(unset);
        assert!(
            path.ends_with("image-bank-proof-v1/p11scope-ebpf-image-bank-proof-v1"),
            "unset/empty override falls back to the baked object: {}",
            path.display()
        );
    }
}

#[test]
fn proof_object_identity_names_resolved_path_and_sha256() {
    // Every root run names the object bytes it loaded; the
    // script greps this line and compares against the staged
    // object it pinned through the override.
    // proof_object_bytes emits the P11_BANK_PROOF_OBJECT line; this
    // test pins what it resolves to.
    let bytes = super::proof_object_bytes().expect("proof object present");
    let path = super::proof_object_path();
    assert!(!bytes.is_empty(), "proof object is non-empty");
    match std::env::var(super::PROOF_OBJECT_OVERRIDE_ENV)
        .ok()
        .filter(|path| !path.is_empty())
    {
        Some(pinned) => assert_eq!(path, PathBuf::from(pinned), "identity names the override"),
        None => assert!(
            path.ends_with("image-bank-proof-v1/p11scope-ebpf-image-bank-proof-v1"),
            "identity names the baked object: {}",
            path.display()
        ),
    }
}

#[test]
fn n5_budgets_match_the_fixed_numbers() {
    // Plan row N5 fixes the numbers; any miss is FAIL, not a
    // retune, so the constants are pinned, not just used.
    assert_eq!(
        super::N5_CALLS_PER_RUN,
        1_000_000,
        "1M completed calls per run"
    );
    assert_eq!(super::N5_RUNS_PER_LEG, 5, "5 runs per leg");
    assert_eq!(super::N5_ADDED_BUDGET_NS, 250.0, "250 ns added budget");
    assert_eq!(super::N5_PCT_BUDGET, 15.0, "15% budget");
}

#[test]
fn n5_ns_per_call_divides_elapsed_by_calls() {
    assert_eq!(
        super::n5_ns_per_call(2_500_000_000, 1_000_000),
        2500.0,
        "elapsed over completed calls"
    );
    assert_eq!(
        super::n5_ns_per_call(0, 1_000_000),
        0.0,
        "zero elapsed is zero per call"
    );
}

#[test]
fn n5_median_picks_the_middle() {
    assert_eq!(
        super::n5_median(&[3.0, 1.0, 5.0, 2.0, 4.0]),
        Some(3.0),
        "middle of five unsorted runs"
    );
    assert_eq!(
        super::n5_median(&[1.0, 2.0, 3.0, 4.0]),
        Some(2.5),
        "even counts average the two middles"
    );
    assert_eq!(super::n5_median(&[7.0]), Some(7.0), "single value");
    assert_eq!(super::n5_median(&[]), None, "empty has no median");
}

#[test]
fn n5_spread_reports_min_and_max() {
    assert_eq!(
        super::n5_spread(&[3.0, 1.0, 5.0, 2.0, 4.0]),
        Some((1.0, 5.0)),
        "min and max over unsorted runs"
    );
    assert_eq!(
        super::n5_spread(&[7.0]),
        Some((7.0, 7.0)),
        "single value spreads to itself"
    );
    assert_eq!(super::n5_spread(&[]), None, "empty has no spread");
}

#[test]
fn n5_added_subtracts_the_baseline() {
    assert_eq!(
        super::n5_added(1200.0, 1000.0),
        200.0,
        "added is dispatcher-on minus dispatcher-off"
    );
    assert_eq!(
        super::n5_added(900.0, 1000.0),
        -100.0,
        "negative added is scheduling noise, not an error"
    );
}

#[test]
fn n5_run_pct_ratios_added_over_traced() {
    assert_eq!(
        super::n5_run_pct(100.0, 1100.0, 1250.0),
        Some(15.0),
        "150 added over 1000 traced is exactly 15"
    );
    assert_eq!(
        super::n5_run_pct(100.0, 1100.0, 1100.0),
        Some(0.0),
        "zero added is zero percent"
    );
    assert_eq!(
        super::n5_run_pct(1000.0, 1000.0, 1200.0),
        None,
        "zero traced baseline has no ratio"
    );
    assert_eq!(
        super::n5_run_pct(1200.0, 1000.0, 1200.0),
        None,
        "negative traced baseline has no ratio"
    );
}

#[test]
fn n5_verdict_needs_both_budgets() {
    let pass = super::n5_verdict(&[200.0; 5], &[10.0; 5]);
    assert!(pass.pass, "within both budgets passes");
    assert!(pass.absolute_pass, "independent absolute gate passes");
    assert_eq!(super::n5_verdict_label(&pass), "PASS");
    assert_eq!(pass.median_added_ns, 200.0, "added median");
    assert_eq!(
        (pass.min_added_ns, pass.max_added_ns),
        (200.0, 200.0),
        "added spread"
    );
    assert_eq!(pass.median_pct, 10.0, "pct median");
    assert_eq!((pass.min_pct, pass.max_pct), (10.0, 10.0), "pct spread");
    let over_added = super::n5_verdict(&[300.0, 100.0, 300.0, 100.0, 300.0], &[10.0; 5]);
    assert_eq!(over_added.median_added_ns, 300.0, "added median over 250");
    assert!(!over_added.pass, "median added over budget fails");
    assert!(!over_added.absolute_pass, "absolute diagnostic fails");
    assert_eq!(super::n5_verdict_label(&over_added), "FAIL");
    let over_pct = super::n5_verdict(&[200.0; 5], &[30.0, 1.0, 30.0, 1.0, 30.0]);
    assert_eq!(over_pct.median_pct, 30.0, "pct median over 15");
    assert!(!over_pct.pass, "median pct over budget fails");
    assert!(
        over_pct.absolute_pass,
        "absolute pass cannot waive percentage"
    );
    assert_eq!(super::n5_verdict_label(&over_pct), "FAIL");
    let empty = super::n5_verdict(&[], &[]);
    assert!(!empty.pass, "empty inputs never pass");
    assert_eq!(super::n5_verdict_label(&empty), "UNQUALIFIED");
}

#[test]
fn n5_verdict_boundary_budgets_pass() {
    // Both gates are inclusive: exactly 250 ns and exactly 15%
    // pass.
    let exact = super::n5_verdict(&[250.0; 5], &[15.0; 5]);
    assert!(exact.pass, "exactly the added and pct budgets passes");
    assert_eq!(super::n5_verdict_label(&exact), "PASS");
}

#[test]
fn n5_check_counts_accepts_exact_counts_only() {
    fn base() -> (super::BankAccount, super::BankControl) {
        let account = super::BankAccount {
            admitted: 1_000_000,
            completed: 1_000_000,
            ..Default::default()
        };
        let control = super::BankControl {
            limit: super::TICKET_LIMIT,
            next_ticket: 1,
            ..Default::default()
        };
        (account, control)
    }
    let (account, control) = base();
    assert!(
        super::n5_check_counts(1_000_000, &account, &control, 1).is_ok(),
        "exact counts pass"
    );
    let mut bad = base();
    bad.0.admitted = 999_999;
    let short = super::n5_check_counts(1_000_000, &bad.0, &bad.1, 1);
    assert!(
        short.is_err_and(|reason| reason.contains("admitted")),
        "short admitted names admitted"
    );
    let mut bad = base();
    bad.0.admitted = 1_000_001;
    let over = super::n5_check_counts(1_000_000, &bad.0, &bad.1, 1);
    assert!(
        over.is_err_and(|reason| reason.contains("admitted")),
        "over admitted names admitted"
    );
    let mut bad = base();
    bad.0.completed = 999_999;
    let incomplete = super::n5_check_counts(1_000_000, &bad.0, &bad.1, 1);
    assert!(
        incomplete.is_err_and(|reason| reason.contains("completed")),
        "missing completions name completed"
    );
    let mut bad = base();
    bad.0.live = 1;
    let live = super::n5_check_counts(1_000_000, &bad.0, &bad.1, 1);
    assert!(
        live.is_err_and(|reason| reason.contains("live")),
        "live names live"
    );
    let mut bad = base();
    bad.0.faults = 1;
    let faults = super::n5_check_counts(1_000_000, &bad.0, &bad.1, 1);
    assert!(
        faults.is_err_and(|reason| reason.contains("faults")),
        "faults name faults"
    );
    for bucket in ["cookie", "seed", "present", "insert"] {
        let mut bad = base();
        match bucket {
            "cookie" => bad.0.cookie_failures = 1,
            "seed" => bad.0.seed_failures = 1,
            "present" => bad.0.start_present = 1,
            _ => bad.0.start_insert_failures = 1,
        }
        let refused = super::n5_check_counts(1_000_000, &bad.0, &bad.1, 1);
        assert!(
            refused.is_err_and(|reason| reason.contains("failures")),
            "{bucket} refusals name failures"
        );
    }
    let mut bad = base();
    bad.1.next_ticket = 2;
    let extra_ticket = super::n5_check_counts(1_000_000, &bad.0, &bad.1, 1);
    assert!(
        extra_ticket.is_err_and(|reason| reason.contains("next_ticket")),
        "extra ticket names next_ticket"
    );
}

#[test]
fn n5_workload_args_cover_one_and_four_threads() {
    assert_eq!(
        super::n5_workload_args(1),
        Some(vec!["call".to_string(), "1000000".to_string()]),
        "one thread calls 1M times"
    );
    assert_eq!(
        super::n5_workload_args(4),
        Some(vec![
            "threads".to_string(),
            "4".to_string(),
            "250000".to_string()
        ]),
        "four threads split 1M calls"
    );
    for threads in [0, 2, 3, 5, 8] {
        assert_eq!(
            super::n5_workload_args(threads),
            None,
            "no N5 workload for {threads} threads"
        );
    }
}

#[test]
fn n5_elapsed_ns_counts_whole_nanoseconds() {
    assert_eq!(
        super::n5_elapsed_ns(Duration::new(2, 500_000_000)),
        2_500_000_000,
        "seconds plus subsecond nanos"
    );
    assert_eq!(super::n5_elapsed_ns(Duration::ZERO), 0, "zero stays zero");
}

#[test]
fn per_call_overhead_cell_checks_completeness_before_timing() {
    // The N5 cell gates every traced run on exact counts before it
    // times anything: a timing from an incomplete run is never
    // evidence. The traced-run helper orders the completeness
    // check before the ns/call computation; the cell drives it
    // for both traced legs and prints the run, verdict, env and
    // skip lines the E4 script greps.
    let source = crate::test_support::split_sources::read("src/attach/image_bank_proof.rs");
    let body = fn_body_between(
        source,
        "fn privileged_image_bank_per_call_overhead",
        "fn verifier_tail_keeps_last_60_lines",
    );
    for marker in [
        "P11_BANK_N5_env",
        "P11_BANK_N5_run",
        "P11_BANK_N5_verdict",
        "P11_BANK_N5_SKIP",
    ] {
        assert!(body.contains(marker), "N5 prints {marker}");
    }
    assert!(
        body.contains("multi_functional_probe"),
        "N5 gates on the functional probe, never a version"
    );
    assert!(
        body.contains("attach_direct_entry"),
        "N5 leg b attaches the bank entry directly"
    );
    assert!(
        body.matches("n5_run_traced").count() >= 2,
        "both traced legs run through the completeness gate"
    );
    let helper = fn_body_between(source, "fn n5_run_traced", "fn n5_run_untraced");
    let check = helper
        .find("n5_check_counts")
        .expect("traced runs gate on completeness");
    let timed = helper
        .find("n5_ns_per_call")
        .expect("traced runs compute ns per call");
    assert!(check < timed, "never a timing from an incomplete run");
}

#[test]
fn proof_fixture_override_selects_explicit_path() {
    // A prebuilt fixture carries the E4 Fedora leg (no build on
    // that host): an explicit non-empty override wins,
    // unset/empty falls back to the cell-local build.
    let dir = PathBuf::from("/tmp/n5-cell");
    let explicit = super::resolve_fixture_path(&dir, Some("/tmp/pinned-fixture"));
    assert_eq!(
        explicit,
        PathBuf::from("/tmp/pinned-fixture"),
        "explicit override wins"
    );
    for unset in [None, Some("")] {
        let path = super::resolve_fixture_path(&dir, unset);
        assert_eq!(
            path,
            dir.join("image-bank-fixture"),
            "unset/empty override falls back to the cell build"
        );
    }
}
