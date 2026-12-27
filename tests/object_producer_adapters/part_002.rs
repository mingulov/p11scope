
/// G03/E2: the production emission cleanup decision retires before
/// gating. `emission_finalize` — the shared production function the BPF
/// return root calls — attempts the injected removal on ALL four
/// (emitted x retired) cells, never short-circuited by emission
/// failure; it submits only when both hold and faults otherwise. The
/// `emitted && remove()` mutant (skipped cleanup on emission failure)
/// fails here: the emitted=false cells observe zero attempts.
#[test]
fn object_emission_finalize_always_attempts_removal() {
    use p11scope_ebpf_common::object_flow::emission_finalize;
    for emitted in [false, true] {
        for retired in [false, true] {
            let mut attempts = 0;
            let outcome = emission_finalize(emitted, || {
                attempts += 1;
                retired
            });
            assert_eq!(
                attempts, 1,
                "emitted={emitted} retired={retired}: the removal is attempted exactly once"
            );
            assert_eq!(
                outcome.submitted,
                emitted && retired,
                "emitted={emitted} retired={retired}: submit only on both"
            );
            assert_eq!(
                outcome.faulted,
                !(emitted && retired),
                "emitted={emitted} retired={retired}: fault on either failure"
            );
        }
    }
}

/// Each refusal arm of both object return copies retires the owned START and
/// faults before it returns; after the emission cleanup nothing reads START
/// or a side row, and the record is submitted only if that cleanup succeeded.
/// A kept row would be read by the thread's next call.
///
/// This reads the source: no host test runs the return probe, and the built
/// object does not tell one refusal arm from another.
fn check_return_refusals_retire() {
    let code = split_sources::read("crates/ebpf/src/main.rs")
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("//"))
        .collect::<Vec<_>>()
        .join(" ");
    for (copy, next, retire) in [
        (
            "fn object_return_ordinary(",
            "fn object_return<const JOURNAL: bool",
            "owned_start_remove(&key, true)",
        ),
        (
            "fn object_return<const JOURNAL: bool",
            "p11_link_fork_allowed",
            "start_remove_for::<JOURNAL>(",
        ),
    ] {
        let body = source_between(&code, copy, next);
        for refusal in [
            "if ready.is_none() {",
            "if !agreed {",
            "p11_link_current_identity(&mut image)",
        ] {
            let (_, arm) = body.split_once(refusal).expect(refusal);
            let (arm, _) = arm.split_once("return 0;").expect("the arm returns");
            assert!(arm.contains(retire), "{copy}: {refusal} must retire");
            assert!(arm.contains("p11_object_fault()"), "{copy}: {refusal} must fault");
        }
        let (_, after) = body.split_once("emission_finalize(").expect("emission cleanup");
        assert!(after.contains("if !outcome.submitted {"), "{copy}");
        assert!(after.find("if !outcome.submitted {") < after.find("entry.submit(0)"), "{copy}");
        assert_eq!(body.matches("entry.submit(0)").count(), 1, "{copy}");
        for read in ["(*start)", "&*start", "p11_object_side_get"] {
            assert!(!after.contains(read), "{copy}: {read} after the row was retired");
        }
    }
}

/// G03/E2: every root-level return refusal attempts owned cleanup through
/// the checked owner path, and unproved ownership never authorizes forced
/// deletion. The native fixture drives the real owner transactions; the
/// emission cleanup decision is the shared `emission_finalize` (run by
/// `object_emission_finalize_always_attempts_removal`).
#[test]
fn object_root_refusal_always_attempts_owned_cleanup() {
    owner_fixture::run_object_subcommand(
        "object_producer_return_refusals_retire_owned_state",
        "object custody return refusals passed",
    );
    check_return_refusals_retire();
}
