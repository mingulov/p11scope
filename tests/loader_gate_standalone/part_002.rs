/// Three unacknowledged generations force one hit through four word
/// changes; the fifth step counts undecided and refuses.
#[test]
fn loader_gate_harness_undecided_counted() {
    drive_gate_hook(
        "undecided-counted",
        &[
            "ASSERT three_admitted_unacked",
            "ASSERT nothing_reclaimed",
            "ASSERT hit_parked_before_cas",
            "ASSERT exhausted_hit_refuses",
            "ASSERT one_refusal_counted",
            "ASSERT one_undecided_counted",
            "ASSERT fourth_floor_visible",
        ],
    );
}

/// A hit compare-and-swap against a same-code newer-generation word
/// fails: the compare is generation-exact, not code-only.
#[test]
fn loader_gate_harness_cas_rejects_same_code_newer_generation() {
    drive_gate_hook(
        "cas-rejects-same-code-newer-generation",
        &[
            "ASSERT hit_parked_before_cas",
            "ASSERT peer_fuses_gen2",
            "ASSERT peer_retires_gen2",
            "ASSERT same_code_newer_gen_visible",
            "ASSERT stale_cas_loses_pending",
            "ASSERT retire_stands",
            "ASSERT two_admitted_counted",
            "ASSERT one_reclaim_counted",
        ],
    );
}

/// Three threads race one fused reuse: all resolve, one reclaim and
/// one admission count.
#[test]
fn loader_gate_harness_concurrent_fused_reuse_trio() {
    drive_gate_hook(
        "concurrent-fused-reuse-trio",
        &[
            "ASSERT trio_all_resolve",
            "ASSERT trio_admitted_once",
            "ASSERT trio_reclaim_once",
            "ASSERT trio_no_refusals",
            "ASSERT trio_gauge_one",
        ],
    );
}

/// A hit parked across three full generations fails its
/// compare-and-swap on the newer word and refuses stale, counted.
#[test]
fn loader_gate_harness_claim_stale_across_two_cycles() {
    drive_gate_hook(
        "claim-stale-across-two-cycles",
        &[
            "ASSERT hit_parked_before_cas",
            "ASSERT cycle3_reclaims",
            "ASSERT row_burned_gen3",
            "ASSERT stale_two_cycles_refuses",
            "ASSERT one_refusal_counted",
            "ASSERT three_admitted_counted",
            "ASSERT three_reclaimed_counted",
            "ASSERT gauge_settled_zero",
        ],
    );
}

/// Two concurrent admits for one slot: one winner, the loser refuses
/// counted.
#[test]
fn loader_gate_harness_admit_concurrent_one_winner() {
    drive_gate_hook(
        "admit-concurrent-one-winner",
        &[
            "ASSERT admit_parked_before_cas",
            "ASSERT peer_admits_first",
            "ASSERT row_armed",
            "ASSERT loser_refuses",
            "ASSERT one_admitted_counted",
            "ASSERT one_refusal_counted",
        ],
    );
}

/// Two retires for one live row: one winner, the loser refuses counted
/// on the untouched retired row.
#[test]
fn loader_gate_harness_retire_double_one_winner() {
    drive_gate_hook(
        "retire-double-one-winner",
        &[
            "ASSERT retire_parked_before_cas",
            "ASSERT peer_retires_first",
            "ASSERT row_retired",
            "ASSERT loser_refuses",
            "ASSERT retired_row_untouched",
            "ASSERT one_retired_counted",
            "ASSERT one_refusal_counted",
        ],
    );
}

/// A successor hit landing in the unacknowledged retire window stays
/// pending uncounted; the retire then completes owned.
#[test]
fn loader_gate_harness_retire_window_unacked_pending() {
    drive_gate_hook(
        "retire-window-unacked-pending",
        &[
            "ASSERT retire_parked_after_cas",
            "ASSERT retired_word_visible",
            "ASSERT successor_pending_in_window",
            "ASSERT successor_still_pending",
            "ASSERT pending_never_counted",
            "ASSERT retire_completes_after_release",
            "ASSERT one_retired_counted",
        ],
    );
}

/// A retire parked while the slot moves to a successor refuses counted
/// on release; the successor word is untouched.
#[test]
fn loader_gate_harness_retire_stale_across_cycle() {
    drive_gate_hook(
        "retire-stale-across-cycle",
        &[
            "ASSERT retire_parked_before_cas",
            "ASSERT peer_reclaims",
            "ASSERT successor_admits",
            "ASSERT successor_armed",
            "ASSERT stale_retire_refuses",
            "ASSERT successor_untouched",
            "ASSERT one_refusal_counted",
        ],
    );
}

/// Two acknowledgements racing one retired row: one reclaim counts,
/// both return 0, nothing refuses.
#[test]
fn loader_gate_harness_ack_concurrent_one_winner() {
    drive_gate_hook(
        "ack-concurrent-one-winner",
        &[
            "ASSERT ack_parked_before_cas",
            "ASSERT peer_reclaims_first",
            "ASSERT row_burned",
            "ASSERT loser_reads_burned_zero",
            "ASSERT one_reclaim_counted",
            "ASSERT no_refusals",
        ],
    );
}

/// An acknowledgement parked across a successor cycle returns 0
/// through K1 uncounted; the successor's own acknowledgement later
/// succeeds on the untouched row.
#[test]
fn loader_gate_harness_ack_stale_across_cycle() {
    drive_gate_hook(
        "ack-stale-across-cycle",
        &[
            "ASSERT ack_parked_before_cas",
            "ASSERT peer_reclaims_gen1",
            "ASSERT successor_retired_visible",
            "ASSERT stale_ack_reads_past_zero",
            "ASSERT successor_stays_retired",
            "ASSERT successor_ack_succeeds",
            "ASSERT two_reclaimed_counted",
        ],
    );
}

/// An acknowledgement before userspace stored its generation answers
/// -2, uncounted, with the row untouched.
#[test]
fn loader_gate_harness_ack_pending() {
    drive_gate_hook(
        "ack-pending",
        &[
            "ASSERT ack_pending_unacked",
            "ASSERT pending_never_counted",
            "ASSERT row_untouched",
            "ASSERT nothing_reclaimed",
        ],
    );
}

/// A fused-reuse hit losing its compare-and-swap twice resolves on
/// its third read.
#[test]
fn loader_gate_harness_hit_reuse_loses_twice() {
    drive_gate_hook(
        "hit-reuse-loses-twice",
        &[
            "ASSERT hit_parked_first_cas",
            "ASSERT peer_reclaims_first",
            "ASSERT hit_parked_second_cas",
            "ASSERT peer_admits_gen2",
            "ASSERT held_hit_resolves_third_read",
            "ASSERT two_admitted_counted",
            "ASSERT one_reclaim_counted",
        ],
    );
}

/// Every invalid word shape at every entry point refuses -1 with the
/// row untouched; the reading entries also count corrupt.
#[test]
fn loader_gate_harness_corrupt_word_refuses() {
    drive_gate_hook(
        "corrupt-word-refuses",
        &[
            "ASSERT hit_refuses_corrupt",
            "ASSERT hit_corrupt_counted",
            "ASSERT admit_refuses_corrupt",
            "ASSERT admit_corrupt_counted",
            "ASSERT lookup_refuses_corrupt",
            "ASSERT lookup_corrupt_untouched",
            "ASSERT retire_refuses_corrupt",
            "ASSERT retire_corrupt_untouched",
            "ASSERT ack_refuses_corrupt",
            "ASSERT ack_corrupt_counted",
            "ASSERT no_undecided",
        ],
    );
}

/// Lookup resolves only the exact live word: retired, burned and
/// successor words under an admitted cookie refuse.
#[test]
fn loader_gate_harness_lookup_exact_word() {
    drive_gate_hook(
        "lookup-exact-word",
        &[
            "ASSERT live_resolves",
            "ASSERT retired_refuses",
            "ASSERT burned_refuses",
            "ASSERT stale_gen_refuses",
            "ASSERT live_successor_resolves",
            "ASSERT three_refusals_counted",
        ],
    );
}

/// A wrong acknowledgement value on either consuming path reads
/// pending; only the exact generation fuses.
#[test]
fn loader_gate_harness_ack_word_mismatch_pending() {
    drive_gate_hook(
        "ack-word-mismatch-pending",
        &[
            "ASSERT wrong_ack_hit_pending",
            "ASSERT wrong_ack_ack_pending",
            "ASSERT mismatch_row_untouched",
            "ASSERT pending_never_counted",
            "ASSERT exact_ack_fuses",
            "ASSERT successor_armed",
        ],
    );
}

/// The C row-word codec agrees with the ebpf-common codec on every
/// golden vector: encodings match, validity matches, emptiness
/// matches. Pins the two sides to each other, not to prose.
#[test]
fn loader_gate_row_word_codec_matches_rust() {
    use p11scope_ebpf_common::loader_gate::{LoaderGateCode, loader_gate_decode, loader_gate_encode};
    let (work, binary) = compile_harness("loader_gate_harness.c", "gate", "codec-golden");
    let run = std::process::Command::new(&binary)
        .arg("codec-golden")
        .output()
        .expect("run codec-golden scenario");
    let stdout = String::from_utf8_lossy(&run.stdout).into_owned();
    assert!(
        run.status.success(),
        "codec-golden must pass:\n{stdout}\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(
        stdout.contains("SCENARIO codec-golden PASS"),
        "codec-golden must print PASS:\n{stdout}"
    );
    let mut encodes = 0u32;
    let mut valids = 0u32;
    let mut empties = 0u32;
    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix("ENCODE ") {
            let fields: Vec<u64> = rest
                .split_whitespace()
                .map(|f| f.parse().expect("u64 field"))
                .collect();
            assert_eq!(fields.len(), 3, "ENCODE line shape: {line}");
            let generation = u32::try_from(fields[0]).expect("u32 generation");
            let code = u32::try_from(fields[1]).expect("u32 code");
            let rust = loader_gate_encode(
                generation,
                LoaderGateCode::from_raw(code).expect("known code"),
            );
            assert_eq!(rust, fields[2], "C and Rust encode {generation}:{code}");
            encodes += 1;
        } else if let Some(rest) = line.strip_prefix("VALID ") {
            let fields: Vec<u64> = rest
                .split_whitespace()
                .map(|f| f.parse().expect("u64 field"))
                .collect();
            assert_eq!(fields.len(), 2, "VALID line shape: {line}");
            assert_eq!(
                loader_gate_decode(fields[0]).is_ok(),
                fields[1] == 1,
                "C and Rust validity of {:#018x}",
                fields[0]
            );
            valids += 1;
        } else if let Some(rest) = line.strip_prefix("EMPTY ") {
            let fields: Vec<u64> = rest
                .split_whitespace()
                .map(|f| f.parse().expect("u64 field"))
                .collect();
            assert_eq!(fields.len(), 2, "EMPTY line shape: {line}");
            let code = fields[0] as u32;
            assert_eq!(
                code == LoaderGateCode::Virgin.raw() || code == LoaderGateCode::Burned.raw(),
                fields[1] == 1,
                "C and Rust emptiness of {:#018x}",
                fields[0]
            );
            empties += 1;
        }
    }
    assert_eq!(
        (encodes, valids, empties),
        (9, 14, 14),
        "golden line counts"
    );
    let _ = std::fs::remove_dir_all(&work);
}

/// Bank-qualified identity: A holds its identity while B reissues
/// the local ticket; identities stay distinct and stable.
#[test]
fn loader_ticket_harness_identity_distinct() {
    drive_tickets(
        "identity-distinct",
        &[
            "ASSERT identity_a_legacy_cookie",
            "ASSERT identity_b_disjoint",
            "ASSERT identity_a_survives_cut",
            "ASSERT identity_b_requery_stable",
            "ASSERT identity_ticket_stays_local",
            "ASSERT identity_watermark_monotonic",
        ],
    );
}

/// Full bank lifecycle: stale-cut refusal, exactly-once fold,
/// re-prepare under a fresh incarnation, reissue without repeats.
#[test]
fn loader_ticket_harness_bank_fold_lifecycle() {
    drive_tickets(
        "bank-fold-lifecycle",
        &[
            "ASSERT stale_cut_refuses_until_folded",
            "ASSERT fold_claim_retires_once",
            "ASSERT fold_never_repeats",
            "ASSERT reprepare_cuts_back_fresh",
            "ASSERT reissue_never_repeats_cookie",
            "ASSERT watermark_monotonic_across_incarnations",
        ],
    );
}

/// Eight threads race the fold claim and the re-prepare: each
/// applies once and reissued tickets stay distinct and disjoint.
#[test]
fn loader_ticket_harness_bank_reprepare_race() {
    drive_tickets(
        "bank-reprepare-race",
        &[
            "ASSERT concurrent_fold_once",
            "ASSERT concurrent_reprepare_once",
            "ASSERT concurrent_reissue_disjoint",
        ],
    );
}

/// Exec/return isolation at the seam: each bank's exec invalidates
/// only its own rows, returns join only identical identities.
#[test]
fn loader_ticket_harness_exec_return_isolation() {
    drive_tickets(
        "exec-return-isolation",
        &[
            "ASSERT exec_invalidates_only_own_bank",
            "ASSERT exec_isolation_symmetric",
            "ASSERT return_mismatches_across_banks",
        ],
    );
}

/// Forced CAS exhaustion: settled updates land through the fallback
/// and every unsettled update reports through update_losses.
#[test]
fn loader_ticket_harness_identity_cas_exhaustion() {
    drive_tickets_hook(
        "identity-cas-exhaustion",
        &[
            "ASSERT identity_fallback_settles",
            "ASSERT identity_skip_reports",
            "ASSERT identity_bank_refusal_settles",
            "ASSERT identity_folded_saturates",
            "ASSERT identity_watermark_saturates",
        ],
    );
}

/// Incarnation guard: the top incarnation still issues a qualified
/// identity; one past the 48-bit range refuses without wrapping.
#[test]
fn loader_ticket_harness_bank_incarnation_guard() {
    drive_tickets(
        "incarnation-guard",
        &[
            "ASSERT incarnation_top_issues",
            "ASSERT incarnation_overflow_refuses",
        ],
    );
}

/// Empty slots never fold: admissions leave fold marks alone when the
/// unprepared bank has no issuance to retire.
#[test]
fn loader_ticket_harness_bank_fold_skips_empty() {
    drive_tickets("fold-skips-empty", &["ASSERT fold_skips_empty"]);
}

/// EXEC binding stays local: the current-task cookie returns the
/// per-bank ticket on both banks, never the qualified identity.
#[test]
fn loader_ticket_harness_bank_binding_stays_local() {
    drive_tickets(
        "binding-stays-local",
        &[
            "ASSERT binding_b_stays_local",
            "ASSERT binding_a_stays_local",
        ],
    );
}

/// Bank-variant witness neutrality: failures through the EXEC witness
/// (`p11_link_current_cookie`, count=0) leave the shared health cells
/// flat in a bank build, while the ticket path still counts.
#[test]
fn loader_ticket_harness_bank_witness_neutrality() {
    drive_tickets(
        "bank-witness-neutrality",
        &[
            "ASSERT witness_healthy_flat",
            "ASSERT witness_quota_flat",
            "ASSERT witness_zero_cell_flat",
            "ASSERT witness_create_flat",
            "ASSERT witness_bad_config_flat",
            "ASSERT witness_retry_flat",
            "ASSERT witness_refusals_flat",
            "ASSERT ticket_refusals_count",
            "ASSERT ticket_quota_counts",
            "ASSERT ticket_create_counts",
            "ASSERT ticket_retry_counts",
        ],
    );
}

/// Pending-fold watermark: a healthy admission folds the claimed
/// bank, the retired count is excluded while pending, the retired
/// epoch still serves, and re-prepare completes without cutting.
#[test]
fn loader_ticket_harness_bank_fold_pending_excludes() {
    drive_tickets(
        "fold-pending-excludes",
        &[
            "ASSERT fold_runs_on_healthy_admission",
            "ASSERT pending_fold_excluded_from_watermark",
            "ASSERT retired_epoch_still_serves",
            "ASSERT reprepare_without_cut_stays",
        ],
    );
}

/// The incarnation guard refuses before spending a ticket.
#[test]
fn loader_ticket_harness_bank_guard_spends_nothing() {
    drive_tickets("guard-spends-nothing", &["ASSERT guard_spends_nothing"]);
}

/// A corrupt retained cell charges its owning bank, not the current one.
#[test]
fn loader_ticket_harness_bank_retained_zero_charges_source() {
    drive_tickets(
        "retained-zero-charges-source",
        &["ASSERT retained_zero_charges_source"],
    );
}

/// A retained re-query validates the source domain before serving.
#[test]
fn loader_ticket_harness_bank_retained_validates_source() {
    drive_tickets(
        "retained-validates-source",
        &["ASSERT retained_validates_source"],
    );
}

/// A quota never cuts into a prepared target with a corrupt epoch.
#[test]
fn loader_ticket_harness_bank_cut_refuses_corrupt_target() {
    drive_tickets(
        "cut-refuses-corrupt-target",
        &["ASSERT cut_refuses_corrupt_target"],
    );
}

/// Fold help runs even when the current bank refuses as corrupt.
#[test]
fn loader_ticket_harness_bank_fold_despite_corrupt_current() {
    drive_tickets(
        "fold-despite-corrupt-current",
        &["ASSERT fold_despite_corrupt_current"],
    );
}

/// Re-queries from an overflowed epoch refuse on both entries.
#[test]
fn loader_ticket_harness_bank_hit_overflow_refuses() {
    drive_tickets("hit-overflow-refuses", &["ASSERT hit_overflow_refuses"]);
}

/// Domain before row: the epoch guard fires before the zero-cell check.
#[test]
fn loader_ticket_harness_bank_guard_before_zero_cell() {
    drive_tickets("guard-before-zero-cell", &["ASSERT guard_before_zero_cell"]);
}

/// W2 publication twin: gate-1 issuance without the published select
/// word refuses BAD_CONFIG and spends nothing; the exact pinned
/// image issues ticket 1.
#[test]
fn loader_ticket_harness_select_publication_issues() {
    drive_tickets(
        "select-publication-issues",
        &[
            "ASSERT unpublished_select_word_refuses_bad_config",
            "ASSERT pinned_select_image_exact",
            "ASSERT published_select_word_issues_ticket",
        ],
    );
}

/// Selection validation: unpublished, corrupt or missing SELECT
/// refuses new issues; cut validates its target and prepared bit.
#[test]
fn loader_ticket_harness_bank_select_validation() {
    drive_tickets(
        "bank-select-validation",
        &[
            "ASSERT unpublished_select_refuses",
            "ASSERT missing_select_refuses",
            "ASSERT cut_flips_once_ready",
            "ASSERT bad_select_counted",
        ],
    );
}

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
    assert_loader_gate_atomic_shape(temporary.path());
}

/// Split disassembled bitcode into (function, body) pairs: SSA names
/// repeat across functions, so every use-check below stays inside one
/// body.
fn split_llvm_functions(disassembly: &str) -> Vec<(String, String)> {
    let mut functions = Vec::new();
    let mut current: Option<(String, Vec<String>)> = None;
    for line in disassembly.lines() {
        if line.starts_with("define ") {
            let name = line
                .split('@')
                .nth(1)
                .and_then(|rest| rest.split('(').next())
                .expect("define names a function")
                .to_owned();
            current = Some((name, vec![line.to_owned()]));
        } else if let Some((_, body)) = current.as_mut() {
            body.push(line.to_owned());
            if line == "}" {
                let (name, body) = current.take().expect("open function");
                functions.push((name, body.join("\n")));
            }
        }
    }
    functions
}

/// Count the boundary-delimited occurrences of one SSA name in a body:
/// `%29` must not match inside `%129`.
fn ssa_uses(body: &str, name: &str) -> usize {
    fn is_ident(char: char) -> bool {
        char.is_ascii_alphanumeric() || matches!(char, '_' | '.' | '$' | '-')
    }
    let mut count = 0usize;
    let mut rest = body;
    while let Some(pos) = rest.find(name) {
        let before = rest[..pos].chars().next_back();
        let after = rest[pos + name.len()..].chars().next();
        if before.is_none_or(|char| !is_ident(char)) && after.is_none_or(|char| !is_ident(char)) {
            count += 1;
        }
        rest = &rest[pos + name.len()..];
    }
    count
}

/// V2 atomic-shape check on the compiled BPF bitcode (the scrub
/// suite's object half): gate memory is mutated only by cmpxchg and
/// by result-unused atomicrmw-add (a discarded result is what lets
/// LLVM emit the non-fetch STX form stop_gate.h requires), and the
/// userspace acknowledgement map is loaded but never stored or
/// mutated by BPF.
fn assert_loader_gate_atomic_shape(bitcode_dir: &Path) {
    let bitcode = bitcode_dir.join("loader_gate-loader-gate.bc");
    let disassembly = std::process::Command::new("llvm-dis-18")
        .arg(&bitcode)
        .arg("-o")
        .arg("-")
        .output()
        .expect("disassemble gate bitcode for the shape check");
    assert!(
        disassembly.status.success(),
        "gate shape disassembly: {}",
        String::from_utf8_lossy(&disassembly.stderr)
    );
    let text = String::from_utf8(disassembly.stdout).expect("llvm disassembly is utf-8");
    let functions = split_llvm_functions(&text);
    for entry in [
        "p11_loader_gate_admit",
        "p11_loader_gate_lookup",
        "p11_loader_gate_note_producer_end",
        "p11_loader_gate_cutover",
        "p11_loader_gate_ack",
        "p11_loader_gate_cutover_latched",
        "p11_loader_gate_hit",
    ] {
        assert!(
            functions.iter().any(|(name, _)| name == entry),
            "gate entry {entry} must be present"
        );
    }
    // Closed atomic set: every atomicrmw is an add with a discarded
    // result; no other atomic mnemonic appears.
    let mut adds = 0u32;
    for (name, body) in &functions {
        for line in body.lines() {
            let trimmed = line.trim();
            if trimmed.contains("atomicrmw") {
                let (_, rest) = trimmed
                    .split_once(" = atomicrmw ")
                    .expect("atomicrmw defines a result");
                let op = rest.split_whitespace().next().expect("atomicrmw op");
                assert_eq!(op, "add", "{name}: atomicrmw must be add: {trimmed}");
                let result = trimmed
                    .split_once(" = atomicrmw ")
                    .expect("atomicrmw result")
                    .0;
                assert_eq!(
                    ssa_uses(body, result),
                    1,
                    "{name}: atomicrmw result {result} must be discarded"
                );
                adds += 1;
            }
            if trimmed.contains("cmpxchg") {
                assert!(
                    trimmed.contains("= cmpxchg ptr "),
                    "{name}: unexpected cmpxchg shape: {trimmed}"
                );
            }
        }
    }
    assert!(adds > 0, "the scan observes atomicrmw-add sites");
    // Every mutating entry carries its compare-and-swap: hit, admit,
    // retire, ack and cutover (lookup and the latch read only).
    for entry in [
        "p11_loader_gate_hit",
        "p11_loader_gate_admit",
        "p11_loader_gate_note_producer_end",
        "p11_loader_gate_ack",
        "p11_loader_gate_cutover",
    ] {
        let body = functions
            .iter()
            .find(|(name, _)| name == entry)
            .expect("entry present")
            .1
            .clone();
        assert!(
            body.contains("= cmpxchg "),
            "{entry} must carry a compare-and-swap"
        );
    }
    // Acknowledgement provenance: every BPF use of a LOADER_GATE_ACK
    // cell address is a load. Lookups and pointer casts seed the
    // tainted set in SSA order; any store or atomic through it fails.
    let mut roots = 0u32;
    let mut loads = 0u32;
    let mut stores = 0u32;
    let mut atomics = 0u32;
    for (_, body) in &functions {
        let mut tainted: Vec<String> = Vec::new();
        for line in body.lines() {
            let trimmed = line.trim();
            if trimmed.contains("call ") && trimmed.contains("@LOADER_GATE_ACK") {
                let result = trimmed
                    .split_once(" = call ")
                    .expect("lookup call defines a result")
                    .0;
                tainted.push(result.to_owned());
                roots += 1;
                continue;
            }
            if let Some((result, rhs)) = trimmed.split_once(" = ")
                && [
                    "bitcast ",
                    "getelementptr ",
                    "inttoptr ",
                    "ptrtoint ",
                    "addrspacecast ",
                ]
                .iter()
                .any(|cast| rhs.starts_with(cast))
                && tainted.iter().any(|name| ssa_uses(trimmed, name) > 0)
            {
                tainted.push(result.to_owned());
                continue;
            }
            if !trimmed.contains(", ptr %") {
                continue;
            }
            let pointer = trimmed
                .rsplit(", ptr %")
                .next()
                .expect("pointer operand")
                .split([',', ' '])
                .next()
                .expect("pointer name");
            let pointer = format!("%{pointer}");
            if !tainted.iter().any(|name| name == &pointer) {
                continue;
            }
            if trimmed.contains("= load ") {
                loads += 1;
            } else if trimmed.contains("store ") {
                stores += 1;
            } else if trimmed.contains("atomicrmw") || trimmed.contains("cmpxchg") {
                atomics += 1;
            }
        }
    }
    assert!(roots > 0, "the scan observes acknowledgement lookups");
    assert_eq!(
        loads, roots,
        "every acknowledgement lookup feeds exactly its volatile read"
    );
    assert_eq!(stores, 0, "BPF never stores the acknowledgement map");
    assert_eq!(atomics, 0, "BPF never mutates the acknowledgement map");
}
