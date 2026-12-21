
#[test]
fn direct_entry_attaches_without_reloading() {
    // The N5 dispatcher-off leg attaches the already-loaded slot
    // entry: reloading it would fail AlreadyLoaded at the root
    // run. The entry links through a real multi link (Multi) or
    // aya attach (Singles) with no load of its own; only the
    // return loads here.
    let source = crate::test_support::split_sources::read("src/attach/image_bank_proof.rs");
    let body = fn_body_between(source, "pub fn attach_direct_entry", "pub fn attach_entry");
    assert_eq!(
        body.matches("attach_group").count(),
        2,
        "direct entry and return multi-link"
    );
    assert_eq!(
        body.matches("load_multi()").count(),
        1,
        "only the return multi-loads; the entry is already loaded"
    );
    assert_eq!(
        body.matches("ret.load()").count(),
        1,
        "the Singles return loads plain"
    );
    assert!(
        !body.contains("probe.load()"),
        "the entry never reloads (AlreadyLoaded)"
    );
    assert!(
        body.contains("probe.attach"),
        "Singles entry keeps aya attach"
    );
}

#[test]
fn select_value_round_trips_flip_and_fixed_words() {
    let value = super::select_value(1, 2, [7, 8]);
    assert_eq!(u64_at(&value, 0), 1, "flip word names bank B");
    assert_eq!(u64_at(&value, 8), 2, "flip word names incarnation 2");
    assert_eq!(u64_at(&value, 16), 7, "slot A keeps fixed 7");
    assert_eq!(u64_at(&value, 24), 8, "slot B keeps fixed 8");
}

#[test]
fn flip_select_word_preserves_fixed_incarnations() {
    let current = super::select_value(0, 1, [1, 0]);
    let flipped = super::flip_select_word(&current, 1, 2);
    assert_eq!(u64_at(&flipped, 0), 1, "flip publishes bank B");
    assert_eq!(u64_at(&flipped, 8), 2, "flip publishes incarnation 2");
    assert_eq!(u64_at(&flipped, 16), 1, "flip keeps fixed A");
    assert_eq!(u64_at(&flipped, 24), 0, "flip keeps fixed B");
}

#[test]
fn set_fixed_word_preserves_flip_word_and_other_slot() {
    let preparing = super::select_value(0, 1, [1, 0]);
    let fixed = super::set_fixed_word(&preparing, 1, 2);
    assert_eq!(u64_at(&fixed, 0), 0, "prepare keeps the flip bank");
    assert_eq!(u64_at(&fixed, 8), 1, "prepare keeps the flip incarnation");
    assert_eq!(u64_at(&fixed, 16), 1, "prepare keeps fixed A");
    assert_eq!(u64_at(&fixed, 24), 2, "prepare sets fixed B");
    let aprime = super::select_value(1, 2, [1, 2]);
    let refixed = super::set_fixed_word(&aprime, 0, 3);
    assert_eq!(u64_at(&refixed, 16), 3, "A-prime replaces fixed A");
    assert_eq!(u64_at(&refixed, 24), 2, "A-prime keeps fixed B");
}

#[test]
fn next_incarnation_advances_past_seen() {
    assert_eq!(super::next_incarnation(&[1, 0]), 2, "B follows A");
    assert_eq!(super::next_incarnation(&[1, 2]), 3, "A-prime follows B");
    assert_eq!(super::next_incarnation(&[3, 2]), 4, "never reuses");
}

#[test]
fn closed_zero_admission_needs_gate_live_and_rows() {
    assert!(
        super::closed_zero_admission(0, 0, 0),
        "drained gate with nothing live and no rows is closed-zero"
    );
    assert!(
        !super::closed_zero_admission(0, 0, 1),
        "a held gate ref blocks closed-zero with nothing else outstanding"
    );
    assert!(
        !super::closed_zero_admission(1, 0, 0),
        "a live call blocks closed-zero"
    );
    assert!(
        !super::closed_zero_admission(0, 1, 0),
        "one START row blocks closed-zero"
    );
    assert!(
        !super::closed_zero_admission(0, 5, 0),
        "rows block closed-zero"
    );
    assert!(
        !super::closed_zero_admission(1, 1, 1),
        "everything outstanding blocks closed-zero"
    );
}

#[test]
fn fresh_bank_admission_clean_fails_any_seed_present_or_insert() {
    let mut account = super::BankAccount {
        admitted: 16384,
        completed: 16384,
        ..Default::default()
    };
    assert!(
        super::fresh_bank_admission_clean("A", &account).is_ok(),
        "exact admissions pass"
    );
    account.cookie_failures = 3;
    assert!(
        super::fresh_bank_admission_clean("A", &account).is_ok(),
        "control-counted creation burns stay allowed"
    );
    account.cookie_failures = 0;
    account.seed_failures = 1;
    let seed = super::fresh_bank_admission_clean("A", &account);
    assert!(
        seed.is_err_and(|reason| reason.contains("seed") && reason.contains('8')),
        "seed failures name the seed code"
    );
    account.seed_failures = 0;
    account.start_present = 1;
    let present = super::fresh_bank_admission_clean("B", &account);
    assert!(
        present.is_err_and(|reason| reason.contains("present")),
        "present failures name present"
    );
    account.start_present = 0;
    account.start_insert_failures = 2;
    account.start_insert_errno = (-(libc::E2BIG as i64)) as u64;
    let insert = super::fresh_bank_admission_clean("B", &account);
    assert!(
        insert.is_err_and(|reason| reason.contains("insert")),
        "insert failures name insert"
    );
}

#[test]
fn n5_run_pct_production_ratios_over_production() {
    assert_eq!(
        super::n5_run_pct_production(150.0, 1000.0),
        Some(15.0),
        "150 added over 1000 production is exactly 15"
    );
    assert_eq!(
        super::n5_run_pct_production(0.0, 1000.0),
        Some(0.0),
        "zero added is zero percent"
    );
    assert_eq!(
        super::n5_run_pct_production(150.0, 0.0),
        None,
        "zero production input has no ratio"
    );
    assert_eq!(
        super::n5_run_pct_production(150.0, -5.0),
        None,
        "negative production input has no ratio"
    );
}

#[test]
fn n5_absolute_only_does_not_qualify_full_cell() {
    // Missing production cost leaves the 15% gate unmeasured even
    // when the independent absolute budget is met, including its
    // inclusive boundary. This must not green the full N5 cell.
    for added in [200.0, 250.0] {
        let verdict = super::n5_verdict_ns_only(&[added; 5]);
        assert!(
            !verdict.pass,
            "absolute-only {added} ns cannot qualify the missing percentage gate"
        );
    }
}

#[test]
fn n5_nonfinite_math_does_not_qualify_full_cell() {
    // A valid finite input can still overflow the ratio when
    // negative scheduling noise is divided by a tiny denominator.
    let production = super::n5_production_ns(Some("1e-320")).expect("positive finite input");
    let pct = super::n5_run_pct_production(-100.0, production).expect("ratio");
    assert_eq!(pct, f64::NEG_INFINITY, "ratio overflows negatively");
    let overflow = super::n5_verdict(&[-100.0; 5], &[pct; 5]);
    assert!(!overflow.pass, "overflow cannot qualify full N5");

    for invalid in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let ratio = super::n5_verdict(&[200.0; 5], &[invalid; 5]);
        assert!(!ratio.pass, "nonfinite percentage cannot qualify");
        assert_eq!(super::n5_verdict_label(&ratio), "UNQUALIFIED");
        let added = super::n5_verdict(&[invalid; 5], &[10.0; 5]);
        assert!(!added.pass, "nonfinite added cost cannot qualify");
        assert!(!added.absolute_pass, "nonfinite absolute cost cannot pass");
        let diagnostic = super::n5_verdict_ns_only(&[invalid; 5]);
        assert!(!diagnostic.absolute_pass, "invalid absolute diagnostic");
    }

    let noise = super::n5_verdict(&[-100.0; 5], &[-10.0; 5]);
    assert!(noise.pass, "finite negative scheduling noise stays valid");
    assert_eq!(super::n5_verdict_label(&noise), "PASS");
}

#[test]
fn n5_verdict_ns_only_covers_the_added_gate() {
    let pass = super::n5_verdict_ns_only(&[200.0; 5]);
    assert!(pass.absolute_pass, "within the absolute budget passes");
    assert!(!pass.pass, "the percentage gate remains unqualified");
    assert_eq!(super::n5_verdict_label(&pass), "UNQUALIFIED");
    assert_eq!(pass.median_added_ns, 200.0, "added median");
    assert_eq!(
        (pass.min_added_ns, pass.max_added_ns),
        (200.0, 200.0),
        "added spread"
    );
    assert!(pass.median_pct.is_nan(), "no pct median without input");
    assert!(
        pass.min_pct.is_nan() && pass.max_pct.is_nan(),
        "no pct spread"
    );
    let over = super::n5_verdict_ns_only(&[300.0, 100.0, 300.0, 100.0, 300.0]);
    assert_eq!(over.median_added_ns, 300.0, "added median over 250");
    assert!(!over.absolute_pass, "median added over budget fails");
    assert!(!over.pass, "no full qualification without percentage");
    assert_eq!(super::n5_verdict_label(&over), "UNQUALIFIED");
    let exact = super::n5_verdict_ns_only(&[250.0; 5]);
    assert!(exact.absolute_pass, "exactly the added budget passes");
    assert!(!exact.pass, "the percentage gate remains unqualified");
    let empty = super::n5_verdict_ns_only(&[]);
    assert!(!empty.absolute_pass, "empty absolute input never passes");
    assert!(!empty.pass, "empty inputs never pass");
}

#[test]
fn n5_production_ns_parses_positive_finite() {
    assert_eq!(
        super::n5_production_ns(Some("123.5")),
        Some(123.5),
        "positive finite parses"
    );
    for var in [None, Some(""), Some("abc"), Some("0"), Some("0.0")] {
        assert_eq!(super::n5_production_ns(var), None, "no ratio for {var:?}");
    }
    for var in [Some("-3"), Some("nan"), Some("NaN"), Some("inf")] {
        assert_eq!(super::n5_production_ns(var), None, "no ratio for {var:?}");
    }
}

#[test]
fn inflight_total_calls_counts_warmup_and_free() {
    assert_eq!(super::INFLIGHT_WARMUP, 100, "100 warmup calls per thread");
    assert_eq!(super::INFLIGHT_CALLS, 10000, "10k free calls per thread");
    assert_eq!(super::INFLIGHT_THREADS, 4, "4 threads per phase");
    assert_eq!(
        super::inflight_total_calls(4),
        40400,
        "4 threads times warmup plus free calls"
    );
    assert_eq!(super::inflight_total_calls(1), 10100, "one thread total");
}

#[test]
fn bank_select_carries_fixed_slot_incarnations() {
    // The flip word (bank, incarnation) moves under admissions, so
    // each bank entry stamps its slot's fixed incarnation instead.
    // SELECT carries both: words 0-1 flip, words 2-3 are written at
    // prepare while the slot is empty or reclaimed, never live.
    let native = include_str!("../../../../crates/ebpf/native/image_bank_proof.c");
    let start = native
        .find("struct bank_select {")
        .expect("select struct present");
    let tail = native[start..].find("};").expect("select struct ends");
    let body = &native[start..start + tail];
    assert!(
        body.contains("fixed_inc[2]"),
        "SELECT carries one fixed incarnation per slot"
    );
    assert!(
        native.contains("_Static_assert(sizeof(struct bank_select) == 32"),
        "SELECT ABI is 32 bytes"
    );
}

#[test]
fn bank_gate_is_per_bank() {
    // One gate word per bank (no new map): a selected call holds
    // its bank's ref until it admits or backs out, and closed-zero
    // waits for that bank's word to drain.
    let native = include_str!("../../../../crates/ebpf/native/image_bank_proof.c");
    let at = native.find("} BANK_GATE").expect("gate map present");
    let window = &native[at.saturating_sub(300)..at];
    assert!(
        window.contains("max_entries, 2"),
        "BANK_GATE holds one word per bank"
    );
}

#[test]
fn bank_select_takes_a_per_bank_ref_and_rechecks() {
    // Select reads the flip word, takes that bank's gate ref,
    // re-reads, and on any bank or incarnation change releases
    // and retries (bounded), refusing past the bound. A call
    // racing one flip still admits (into the current bank); a
    // torn or stale read never mints a ref for the wrong bank.
    let native = include_str!("../../../../crates/ebpf/native/image_bank_proof.c");
    let body = fn_body_between(native, "u32 p11_bank_select(", "u32 p11_bank_gate_release(");
    assert!(
        body.contains("BANK_SELECT_TRIES"),
        "select retries across a flip under a named bound"
    );
    assert!(
        body.contains("u32 key = (u32)bank"),
        "select takes the ref on the bank it read"
    );
    assert!(
        body.contains("bank_increment(gate)"),
        "select takes a gate ref"
    );
    assert!(
        body.contains("bank_decrement(gate)"),
        "select backs its ref out on change"
    );
    assert!(
        body.matches("select->bank").count() >= 2,
        "select reads the bank, then re-reads it"
    );
    assert!(
        body.matches("select->incarnation").count() >= 2,
        "select reads the incarnation, then re-reads it"
    );
}

#[test]
fn bank_gate_release_takes_the_serving_slot() {
    // The tail-call-failure path releases exactly the ref its
    // select took: the serving bank travels from select's return
    // into the release, so a per-bank gate never unbalances.
    let native = include_str!("../../../../crates/ebpf/native/image_bank_proof.c");
    assert!(
        native.contains("u32 p11_bank_gate_release(u32 slot)"),
        "the release core takes the serving slot"
    );
    let roots = crate::test_support::split_sources::read("crates/ebpf/src/image_bank_proof.rs");
    assert!(
        roots.contains("fn p11_bank_gate_release(slot: u32)"),
        "the dispatcher roots declare the slotted release"
    );
    assert!(
        roots.contains("p11_bank_gate_release(slot)"),
        "the dispatcher releases the selected slot on tail-call failure"
    );
}

#[test]
fn enter_cores_stamp_the_fixed_slot_incarnation() {
    // The bank-switch race: an entry that reads the flip word's
    // incarnation at admission stamps a route its bank never
    // owned once a flip lands first. Each enter core stamps its
    // slot's fixed word; only the selecting paths read the flip
    // incarnation (to validate it, never to stamp it).
    let native = include_str!("../../../../crates/ebpf/native/image_bank_proof.c");
    let start_a = native
        .find("u32 p11_bank_enter_a(")
        .expect("enter A present");
    let start_b = native
        .find("u32 p11_bank_enter_b(")
        .expect("enter B present");
    let end = native
        .find("u32 p11_bank_complete(")
        .expect("enter cores end");
    for (name, body) in [
        ("enter_a", &native[start_a..start_b]),
        ("enter_b", &native[start_b..end]),
    ] {
        assert!(
            body.contains("fixed_inc[slot]"),
            "{name} stamps its slot's fixed incarnation"
        );
        assert!(
            !body.contains("->incarnation"),
            "{name} never reads the flip word's incarnation"
        );
    }
    for (name, start, end) in [
        (
            "select",
            "u32 p11_bank_select(",
            "u32 p11_bank_gate_release(",
        ),
        (
            "birth dispatcher",
            "int p11_bank_disp_birth(",
            "int p11_bank_birth_a(",
        ),
    ] {
        let body = fn_body_between(native, start, end);
        assert!(
            body.contains("->incarnation"),
            "{name} still validates the flip incarnation (non-vacuous fence)"
        );
    }
}

#[test]
fn birth_dispatcher_rechecks_before_tail_call() {
    // Births route like entries: the birth dispatcher takes the
    // read bank's ref and rechecks, so a birth racing the flip
    // spends the current bank's ticket, never the stale bank's.
    let native = include_str!("../../../../crates/ebpf/native/image_bank_proof.c");
    let body = fn_body_between(native, "int p11_bank_disp_birth(", "int p11_bank_birth_a(");
    assert!(
        body.contains("BANK_SELECT_TRIES"),
        "the birth dispatcher retries across a flip under the same bound"
    );
    assert!(
        body.matches("select->bank").count() >= 2,
        "the birth dispatcher reads the bank, then re-reads it"
    );
    assert!(
        body.matches("select->incarnation").count() >= 2,
        "the birth dispatcher reads the incarnation, then re-reads it"
    );
}

#[test]
fn closed_zero_waits_for_the_gate_to_drain() {
    // A call sitting between select and its START insert holds no
    // live ref and no row yet: without the gate, its bank reads
    // closed-zero under it and a successor reuses the account row.
    let source = crate::test_support::split_sources::read("src/attach/image_bank_proof.rs");
    let body = fn_body_between(source, "pub fn closed_zero(", "pub fn reclaim(");
    assert!(
        body.contains("closed_zero_admission"),
        "closed-zero decides through the admission predicate"
    );
    assert!(
        body.contains("self.gate(slot)"),
        "closed-zero waits for its bank's gate to drain"
    );
}

#[test]
fn n6_n7_fail_seed_present_insert_on_a_fresh_bank() {
    // Fresh under-capacity banks admit cleanly: any seed, present
    // or insert failure fails N6/N7 by name instead of hiding in
    // the burn ledger (the old object shows its private-stack seed
    // failures here; the control run proves it).
    let source = crate::test_support::split_sources::read("src/attach/image_bank_proof.rs");
    let n6 = fn_body_between(
        source,
        "fn privileged_image_bank_exhaustion_262144_then_quota",
        "fn privileged_image_bank_cut_262145th_leader_in_b",
    );
    assert!(
        n6.contains("fresh_bank_admission_clean"),
        "N6 fails seed/present/insert on its fresh bank"
    );
    let n7 = fn_body_between(
        source,
        "fn privileged_image_bank_cut_262145th_leader_in_b",
        "fn privileged_image_bank_concurrent_cut_counts_once",
    );
    assert!(
        n7.matches("fresh_bank_admission_clean").count() >= 2,
        "N7 checks both banks"
    );
}

#[test]
fn admission_failure_line_records_the_seed_code() {
    // Every admission-failure evidence line records the status the
    // enter cores return for a seed failure, so a seed count is
    // never a bare number.
    let source = crate::test_support::split_sources::read("src/attach/image_bank_proof.rs");
    // Needles built at runtime so this pin's own text never
    // satisfies them: every admission-failure evidence line
    // records the seed code.
    let bank_marker: String = ["P11_BANK_ADMISSION_FAILURES", " bank="].concat();
    let code_marker: String = ["seed_status", "="].concat();
    let lines = source.matches(bank_marker.as_str()).count();
    let coded = source.matches(code_marker.as_str()).count();
    assert!(lines > 0, "admission-failure lines exist");
    assert_eq!(
        coded, lines,
        "every admission-failure line records the seed code"
    );
    assert_eq!(
        super::SEED_FAILURE_STATUS,
        8,
        "the recorded code is COOKIE_STATUS_ZERO_CELL"
    );
    let native = include_str!("../../../../crates/ebpf/native/image_bank_proof.c");
    assert!(
        native
            .matches("BANK_FAIL_SEED, 0, COOKIE_STATUS_ZERO_CELL")
            .count()
            == 2,
        "both enter cores return ZERO_CELL for a seed failure"
    );
    let header = include_str!("../../../../crates/ebpf/native/image_identity.h");
    assert!(
        header.contains("COOKIE_STATUS_ZERO_CELL = 8"),
        "ZERO_CELL is status 8"
    );
}

#[test]
fn prepare_assigns_and_flip_publishes_the_fixed_incarnation() {
    // The fixed word is written at prepare (slot empty or
    // reclaimed, nothing in flight) and verified at flip before
    // the flip word moves; the bank entry stamps it from then on.
    let source = crate::test_support::split_sources::read("src/attach/image_bank_proof.rs");
    let prepare = fn_body_between(source, "pub fn prepare(", "pub fn flip(");
    assert!(
        prepare.contains("fixed"),
        "prepare assigns the slot's fixed incarnation"
    );
    let flip = fn_body_between(source, "pub fn flip(", "pub fn closed_zero(");
    assert!(
        flip.contains("fixed"),
        "flip publishes only the prepared fixed incarnation"
    );
}

#[test]
fn n5_off_leg_pre_takes_its_gate_and_balances() {
    // The dispatcher-off leg runs the same bank work with a
    // consistent gate: it pre-takes exactly the run's releases up
    // front (no wrapped gate from an entry that never took a
    // ref), and both gates end at 0 in every traced leg.
    let source = crate::test_support::split_sources::read("src/attach/image_bank_proof.rs");
    let body = fn_body_between(
        source,
        "fn privileged_image_bank_per_call_overhead",
        "fn verifier_tail_keeps_last_60_lines",
    );
    assert!(
        body.contains("pre_take_gate"),
        "the off leg pre-takes its gate"
    );
    assert!(
        body.matches("gate(1)").count() >= 2,
        "both traced legs assert the idle bank's gate too"
    );
}

#[test]
fn n5_cell_reports_production_pct_or_not_computed() {
    // The 15% denominator is the production traced per-call cost
    // (bench method on the same host and window), taken as an
    // input per thread count; without it the cell prints its ns
    // numbers with a named not-computed line, reports the absolute
    // diagnostic, and leaves full qualification unqualified.
    let source = crate::test_support::split_sources::read("src/attach/image_bank_proof.rs");
    let body = fn_body_between(
        source,
        "fn privileged_image_bank_per_call_overhead",
        "fn verifier_tail_keeps_last_60_lines",
    );
    assert!(
        body.contains("N5_PRODUCTION_ENV_1") && body.contains("N5_PRODUCTION_ENV_4"),
        "the cell takes the production cost per thread count"
    );
    assert!(
        body.contains("P11_BANK_N5_pct") && body.contains("not-computed"),
        "the cell reports a named not-computed pct without input"
    );
}

#[test]
fn inflight_phase_cuts_with_calls_in_flight() {
    // The in-flight N8 variant cuts while threads are actively
    // calling (no barrier pause): exact counts split across both
    // banks (each serves some), nothing double-counted, gates
    // balanced, on Singles and on Multi.
    let source = crate::test_support::split_sources::read("src/attach/image_bank_proof.rs");
    let phase = fn_body_between(
        source,
        "fn run_inflight_phase(",
        "fn privileged_image_bank_inflight_cut_counts_once",
    );
    for marker in ["inflight", "STARTED", "flip", "gate(0)", "gate(1)"] {
        assert!(phase.contains(marker), "the phase drives {marker}");
    }
    let cell = fn_body_between(
        source,
        "fn privileged_image_bank_inflight_cut_counts_once",
        "fn privileged_image_bank_per_call_overhead",
    );
    assert!(
        cell.matches("run_inflight_phase").count() >= 2,
        "the cell cuts once per backend"
    );
    assert!(
        cell.contains("Backend::Singles") && cell.contains("Backend::Multi"),
        "the cell covers Singles and Multi"
    );
    assert!(
        cell.contains("multi_functional_probe"),
        "the Multi phase gates on the functional probe"
    );
}

#[test]
fn inflight_fixture_calls_through_the_cut() {
    // The fixture's inflight mode warms up, prints STARTED once
    // every thread is past warmup, then calls free (no stdin
    // pause) so the controller's flip lands mid-run.
    assert!(
        super::FIXTURE_SOURCE.contains("inflight"),
        "the fixture has an inflight mode"
    );
    assert!(
        super::FIXTURE_SOURCE.contains("STARTED"),
        "the fixture signals past-warmup"
    );
    assert!(
        super::FIXTURE_SOURCE.contains("#define INFLIGHT_WARMUP 100"),
        "the fixture warmup matches INFLIGHT_WARMUP"
    );
}

/// The inflight fixture mode runs free past STARTED (no stdin
/// pause) and exits cleanly; exercises the mode the in-flight
/// N8 phase drives.
#[test]
fn inflight_fixture_runs_free_past_started() {
    let dir = std::env::temp_dir().join(format!("p11-bank-inflight-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("inflight test dir");
    let fixture = super::compile_fixture(&dir).expect("compile fixture");
    let output = std::process::Command::new(&fixture)
        .args(["inflight", "2", "200"])
        .output()
        .expect("run inflight");
    assert!(
        output.status.success(),
        "inflight exits 0: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        stdout.lines().collect::<Vec<_>>(),
        ["STARTED", "DONE"],
        "inflight signals past-warmup, then finishes"
    );
}

#[test]
fn proof_fixture_identity_names_resolved_path() {
    // compile_fixture honors the override (staged prebuilt) or
    // compiles under the cell dir by default; run with
    // P11SCOPE_IMAGE_BANK_PROOF_FIXTURE set to cover the override
    // branch the way the object identity test does.
    let dir = super::cell_dir("n5-fixture-identity").expect("cell dir");
    let path = super::compile_fixture(&dir).expect("fixture resolves");
    match std::env::var(super::PROOF_FIXTURE_OVERRIDE_ENV)
        .ok()
        .filter(|pinned| !pinned.is_empty())
    {
        Some(pinned) => assert_eq!(path, PathBuf::from(pinned), "identity names the override"),
        None => {
            assert!(path.starts_with(&dir), "default builds under the cell dir");
            assert!(path.is_file(), "default build exists");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}
