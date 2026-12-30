//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry/tests.rs

use super::*;

/// Folded ambiguity ties (R2 twin F3): equal-length richest lists
/// resolve by content (the lexicographically smallest wins), not
/// by hash iteration order — deterministically across runs.
#[test]
pub(super) fn folded_ambiguity_tie_breaks_by_richest_then_smallest_candidates() {
    let key = UnboundExeGroupKey::Path("/bin/x".to_string());
    let exe = unbound_exe(8, 99, Some("/bin/x"), ExeResolution::SystemIndex);
    let pid_with = |pid: u32, first_ns: u64, candidates: &[&str]| UnboundPid {
        pid_host: pid,
        first_call_ns: first_ns,
        calls_at_least: 1,
        exe: UnboundExe {
            identity_candidates: candidates
                .iter()
                .map(|candidate| candidate.to_string())
                .collect(),
            ..exe.clone()
        },
    };
    // Absorb keeps the smallest on ties, whichever arrives first.
    for first in [vec!["/c", "/d"], vec!["/a", "/b"]] {
        let mut bucket = UnboundExeGroup::empty(key.clone(), exe.clone());
        let second = if first[0] == "/c" {
            vec!["/a", "/b"]
        } else {
            vec!["/c", "/d"]
        };
        bucket.absorb(&pid_with(9, 210, &first));
        bucket.absorb(&pid_with(10, 220, &second));
        assert_eq!(
            bucket.ambiguous,
            Some(vec!["/a".to_string(), "/b".to_string()]),
            "absorb breaks ties by content, not arrival order"
        );
    }
    // Merge keeps the smallest on ties, on either side.
    for (left, right) in [
        (vec!["/c", "/d"], vec!["/a", "/b"]),
        (vec!["/a", "/b"], vec!["/c", "/d"]),
    ] {
        let mut target = UnboundExeGroup::empty(key.clone(), exe.clone());
        target.absorb(&pid_with(9, 210, &left));
        let mut other = UnboundExeGroup::empty(key.clone(), exe.clone());
        other.absorb(&pid_with(10, 220, &right));
        target.merge(&other);
        assert_eq!(
            target.ambiguous,
            Some(vec!["/a".to_string(), "/b".to_string()]),
            "merge breaks ties by content, not side"
        );
    }
    // A strictly richer list still wins over a smaller poorer one.
    let mut bucket = UnboundExeGroup::empty(key.clone(), exe.clone());
    bucket.absorb(&pid_with(9, 210, &["/a", "/b"]));
    bucket.absorb(&pid_with(10, 220, &["/c", "/d", "/e"]));
    assert_eq!(
        bucket.ambiguous,
        Some(vec!["/c".to_string(), "/d".to_string(), "/e".to_string()]),
        "richest still wins over smallest"
    );
}

/// Folded ambiguity across staging orders (R2 twin F3b): two
/// images under one path with tied richest lists show the same
/// marker whichever stages first.
#[test]
pub(super) fn folded_ambiguity_winner_is_stable_across_staging_orders() {
    let summarize = |first: &[&str], second: &[&str]| {
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[("/lib/a.so", 11, AdmissionState::Admitted)],
        );
        let domain = NativeDomainId::mint();
        let exe_for = |candidates: &[&str]| UnboundExe {
            id: scopekit_identity::KernelExeId::from_record(8, 99),
            path: Some("/bin/x".to_string()),
            resolution: ExeResolution::SystemIndex,
            identity_candidates: candidates
                .iter()
                .map(|candidate| candidate.to_string())
                .collect(),
        };
        for (index, candidates) in [first, second].into_iter().enumerate() {
            let cookie = DomainCookie::scripted(domain, 41 + index as u64);
            registry.note_unbound_witness_with_image(
                vec![keys[0].clone()],
                210 + index as u64,
                UnboundReason::NoLiveCaller,
                1,
                Some(unbound_image(
                    cookie,
                    9 + index as u32,
                    210 + index as u64,
                    1,
                    exe_for(candidates),
                )),
            );
        }
        registry.publish();
        let summary = registry.unidentified_exe_summary();
        assert_eq!(summary.groups.len(), 1);
        summary.groups[0].ambiguous.clone()
    };
    let left = summarize(&["/a", "/b"], &["/c", "/d"]);
    let right = summarize(&["/c", "/d"], &["/a", "/b"]);
    assert_eq!(left, right, "the tie winner ignores staging order");
    assert_eq!(
        left,
        Some(vec!["/a".to_string(), "/b".to_string()]),
        "the tie winner is the smallest list"
    );
}

/// The EXEC backfill updates every image set holding the cookie
/// (the EXEC arrived after the row staged); other cookies keep
/// their verdict.
#[test]
pub(super) fn attach_unbound_exe_backfills_every_image_set_holding_the_cookie() {
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[("/lib/a.so", 11, AdmissionState::Admitted)],
    );
    let domain = NativeDomainId::mint();
    let joined = DomainCookie::scripted(domain, 41);
    let other = DomainCookie::scripted(domain, 42);
    let provisional = unbound_exe(0, 0, None, ExeResolution::NoExecRecord);
    for (cookie, pid) in [(joined, 9), (other, 10)] {
        registry.note_unbound_witness_with_image(
            vec![keys[0].clone()],
            210,
            UnboundReason::NoLiveCaller,
            2,
            Some(unbound_image(cookie, pid, 210, 2, provisional.clone())),
        );
    }
    registry.publish();
    let exe = unbound_exe(8, 99, Some("/bin/x"), ExeResolution::SystemIndex);
    registry.attach_unbound_exe(
        joined,
        211,
        unbound_exe(8, 7, Some("/bin/later"), ExeResolution::SystemIndex),
    );
    assert_eq!(
        registry.unidentified_pids()[0].exe,
        provisional,
        "an exec after the call did not make it"
    );
    registry.attach_unbound_exe(joined, 210, exe.clone());
    let module = module_pids(&registry, &keys[0]);
    assert_eq!(module.len(), 2);
    assert_eq!(module[0].exe, exe, "pid order: oldest first call first");
    assert_eq!(module[1].exe, provisional);
    let wide = registry.unidentified_pids();
    assert_eq!(wide.len(), 2);
    assert_eq!(wide[0].exe, exe);
    assert_eq!(wide[1].exe, provisional);
    // Unknown cookies attach nowhere and refuse nothing.
    registry.attach_unbound_exe(DomainCookie::scripted(domain, 43), 210, exe);
    assert_eq!(registry.unidentified_pids().len(), 2);
}

/// The loss flip marks only the domain's still-unjoined images
/// `exec_record_lost`: joined pairs and other domains keep their
/// verdicts.
#[test]
pub(super) fn exec_loss_flip_marks_only_domain_unknowns_lost() {
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[("/lib/a.so", 11, AdmissionState::Admitted)],
    );
    let lost = NativeDomainId::mint();
    let kept = NativeDomainId::mint();
    let provisional = unbound_exe(0, 0, None, ExeResolution::NoExecRecord);
    let joined = unbound_exe(8, 99, Some("/bin/x"), ExeResolution::ProcAlive);
    for (cookie, pid, first_ns, exe) in [
        (
            DomainCookie::scripted(lost, 41),
            9,
            210,
            provisional.clone(),
        ),
        (DomainCookie::scripted(lost, 42), 10, 220, joined.clone()),
        (
            DomainCookie::scripted(kept, 43),
            11,
            230,
            provisional.clone(),
        ),
    ] {
        registry.note_unbound_witness_with_image(
            vec![keys[0].clone()],
            first_ns,
            UnboundReason::NoLiveCaller,
            2,
            Some(unbound_image(cookie, pid, first_ns, 2, exe)),
        );
    }
    registry.publish();
    registry.flip_unbound_exec_loss(lost);
    let lost_exe = unbound_exe(0, 0, None, ExeResolution::ExecRecordLost);
    for pids in [
        module_pids(&registry, &keys[0]),
        registry.unidentified_pids(),
    ] {
        assert_eq!(pids.len(), 3);
        let by_pid: HashMap<u32, &UnboundPid> =
            pids.iter().map(|pid| (pid.pid_host, pid)).collect();
        assert_eq!(
            by_pid[&9].exe, lost_exe,
            "the lost domain's unjoined image flips"
        );
        assert_eq!(
            by_pid[&10].exe, joined,
            "the joined image keeps its executable"
        );
        assert_eq!(
            by_pid[&11].exe, provisional,
            "other domains keep their verdict"
        );
    }
    // Flipping twice, or an empty domain, changes nothing.
    registry.flip_unbound_exec_loss(lost);
    registry.flip_unbound_exec_loss(NativeDomainId::mint());
    assert_eq!(registry.unidentified_pids().len(), 3);
}

/// I1/M3 (C4 review): an endpoint two admitted modules share witnesses
/// an edge only when exactly one of them has an edge to the bound
/// caller, and is module-level use only when it names one module.
/// Every decided row lands in exactly one placement.
#[test]
pub(super) fn a_shared_endpoint_witnesses_only_an_unambiguous_edge_and_counts_reconcile() {
    let mut registry = registry();
    let a = module_info("/lib/a.so", 11, AdmissionState::Admitted);
    let b = module_info("/lib/b.so", 12, AdmissionState::Admitted);
    let (ka, kb) = (a.key.clone(), b.key.clone());
    registry.note_mapping(CallerId(0), 50, a.clone(), 100);
    registry.note_mapping(CallerId(1), 51, a, 100);
    registry.note_mapping(CallerId(1), 51, b, 100);
    registry.publish();
    let shared = vec![ka.clone(), kb.clone()];

    // Caller 0 maps only A: its edge to A is the one sharer edge.
    registry.note_bound_witness(CallerId(0), shared.clone(), 200);
    // Caller 1 maps both: which module it used is ambiguous.
    registry.note_bound_witness(CallerId(1), shared.clone(), 210);
    // Caller 2 maps neither: ambiguous, never module-level.
    registry.note_bound_witness(CallerId(2), shared.clone(), 220);
    registry.note_unbound_witness_with_image(shared, 230, UnboundReason::NoLiveCaller, 0, None);
    registry.note_unbound_witness_with_image(
        vec![ka.clone()],
        240,
        UnboundReason::NoLiveCaller,
        0,
        None,
    );
    registry.note_unresolved_witness();
    registry.publish();

    assert!(witnessed(&registry, 0, &ka));
    assert!(!witnessed(&registry, 1, &ka) && !witnessed(&registry, 1, &kb));
    let placement = registry.witness_placement();
    assert_eq!(
        placement,
        WitnessPlacement {
            edge: 1,
            module: 1,
            ambiguous: 3,
            unresolved: 1,
        }
    );
    assert_eq!(placement.total(), 6, "every decided row exactly once");
    assert_eq!(unbound_rows(&registry), placement.module);
    let b_id = registry.module_id_for(&kb).unwrap();
    assert!(registry.module(b_id).unwrap().unbound_use.is_none());
    let shared_gaps = registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == WITNESS_SHARED_ENDPOINT)
        .count();
    assert_eq!(shared_gaps, 2, "once per sharing module");
}

/// A shared-endpoint unbound row folds no entries anywhere: its count
/// names no single module, so the ambiguous placement keeps it out of
/// every module's lower bound.
#[test]
pub(super) fn a_shared_unbound_row_folds_no_entries_into_any_module() {
    let mut registry = registry();
    let a = module_info("/lib/a.so", 11, AdmissionState::Admitted);
    let b = module_info("/lib/b.so", 12, AdmissionState::Admitted);
    let (ka, kb) = (a.key.clone(), b.key.clone());
    registry.note_mapping(CallerId(0), 50, a, 100);
    registry.note_mapping(CallerId(0), 50, b, 100);
    registry.publish();
    registry.note_unbound_witness_with_image(
        vec![ka.clone(), kb.clone()],
        230,
        UnboundReason::NoLiveCaller,
        744,
        None,
    );
    registry.publish();
    assert_eq!(registry.witness_placement().ambiguous, 1);
    for key in [&ka, &kb] {
        let id = registry.module_id_for(key).unwrap();
        assert!(
            registry.module(id).unwrap().unbound_use.is_none(),
            "ambiguous rows fold nothing"
        );
    }
    assert_eq!(unbound_rows(&registry), 0);
}

#[test]
pub(super) fn pending_counts_resolve_with_their_witness_and_report_decisions() {
    // P3: a pending count resolves at publication from the same
    // committed state its witness does — same edge or same
    // rejection — and every pending count reports its placement.
    let mut registry = registry();
    let a = module_info("/lib/a.so", 11, AdmissionState::Admitted);
    let b = module_info("/lib/b.so", 12, AdmissionState::Admitted);
    let (ka, kb) = (a.key.clone(), b.key.clone());
    // A committed; B's mapping stages in the same window as the use.
    registry.note_mapping(CallerId(0), 50, a.clone(), 100);
    registry.publish();
    registry.note_mapping(CallerId(0), 51, b.clone(), 110);
    registry.note_pending_count(
        None,
        7,
        (CallerId(0), None),
        vec![ka.clone(), kb.clone()],
        9,
        120,
        130,
        120,
        0,
    );
    registry.note_bound_witness(CallerId(0), vec![ka.clone(), kb.clone()], 120);
    registry.publish();
    // Together: the witness reads ambiguous and the count drops.
    assert_eq!(registry.witness_placement().ambiguous, 1);
    let decisions = registry.take_pending_count_decisions();
    assert_eq!(decisions.len(), 1, "{decisions:?}");
    assert_eq!(decisions[0].pending_id, 7);
    assert!(
        matches!(
            decisions[0].outcome,
            PendingCountOutcome::Rejected {
                reason: PendingRejection::Ambiguous
            }
        ),
        "{decisions:?}"
    );
    let count_of = |registry: &CallerRegistry, key: &ModuleKey| {
        registry
            .module_id_for(key)
            .and_then(|id| registry.edge(CallerId(0), id))
            .map(|edge| edge.entry_count)
    };
    assert_eq!(count_of(&registry, &ka), Some(0));
    assert_eq!(count_of(&registry, &kb), Some(0));
    assert!(registry.take_pending_count_decisions().is_empty());
    // A single edged module places witness and count together.
    registry.note_pending_count(
        None,
        8,
        (CallerId(0), None),
        vec![ka.clone()],
        12,
        140,
        150,
        140,
        0,
    );
    registry.note_bound_witness(CallerId(0), vec![ka.clone()], 140);
    registry.publish();
    let decisions = registry.take_pending_count_decisions();
    assert_eq!(decisions.len(), 1, "{decisions:?}");
    assert!(
        matches!(
            decisions[0].outcome,
            PendingCountOutcome::Placed { ref module } if module == &ka
        ),
        "{decisions:?}"
    );
    assert_eq!(count_of(&registry, &ka), Some(12));
    // No mapping edge and a retired caller: the witness goes module-level
    // and the count rejects with it.
    registry.retire_caller(CallerId(3), "caller retired".into(), 155);
    registry.note_pending_count(
        None,
        9,
        (CallerId(3), None),
        vec![ka.clone()],
        4,
        160,
        170,
        160,
        0,
    );
    registry.note_bound_witness(CallerId(3), vec![ka.clone()], 160);
    registry.publish();
    let decisions = registry.take_pending_count_decisions();
    assert_eq!(decisions.len(), 1, "{decisions:?}");
    assert!(
        matches!(
            decisions[0].outcome,
            PendingCountOutcome::Rejected {
                reason: PendingRejection::NoEdge
            }
        ),
        "{decisions:?}"
    );
    assert_eq!(registry.witness_placement().module, 1);
    assert_eq!(count_of(&registry, &ka), Some(12));
}

/// M4 (C4 review): a bound row without a mapping edge names its caller
/// (the caller is identified) and never reads as an unidentified image;
/// no witness gap publishes a tgid.
#[test]
pub(super) fn a_no_mapping_edge_row_names_its_caller_and_no_gap_carries_a_tgid() {
    let mut registry = registry();
    let a = module_info("/lib/a.so", 11, AdmissionState::Admitted);
    let ka = a.key.clone();
    registry.note_mapping(CallerId(0), 50, a, 100);
    // A retired caller gets no row from its use.
    registry.retire_caller(CallerId(3), "caller retired".into(), 150);
    registry.publish();
    registry.note_bound_witness(CallerId(3), vec![ka.clone()], 200);
    registry.publish();
    let id = registry.module_id_for(&ka).unwrap();
    let unbound = registry.module(id).unwrap().unbound_use.clone().unwrap();
    assert_eq!(unbound.reasons.get(NO_MAPPING_EDGE), Some(&1));
    let gaps = registry.gaps();
    assert!(
        gaps.iter()
            .any(|gap| gap.subject == WITNESS_WITHOUT_MAPPING && gap.caller == Some(CallerId(3))),
        "{gaps:?}"
    );
    assert!(
        gaps.iter().all(|gap| gap.subject != UNBOUND_USE_SUBJECT),
        "the caller is identified: {gaps:?}"
    );

    registry.note_unbound_witness_with_image(
        vec![ka.clone()],
        210,
        UnboundReason::NoLiveCaller,
        0,
        None,
    );
    let ghost = ModuleKey::known(
        crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 77),
        Some("sha0077".into()),
    );
    registry.note_unbound_witness_with_image(
        vec![ghost],
        220,
        UnboundReason::NoLiveCaller,
        0,
        None,
    );
    registry.publish();
    assert!(
        registry
            .gaps()
            .iter()
            .any(|gap| gap.subject == UNBOUND_USE_SUBJECT)
    );
    assert!(
        registry.gaps().iter().all(|gap| gap.pid.is_none()),
        "{:?}",
        registry.gaps()
    );
    assert_eq!(registry.witness_placement().unresolved, 1);
}

/// C1 (C4 review): the exec-coverage revalidation keeps only live
/// incarnations admitted before the cutoff whose pin, start time and
/// exe identity still prove the admitted image; anything unreadable
/// fails.
#[test]
pub(super) fn revalidation_keeps_only_unchanged_incarnations_admitted_before_the_cutoff() {
    let (source, mut adapter) = adapter();
    for pid in [1, 2, 3, 4, 5, 6] {
        source.spawn(pid, 500 + u64::from(pid));
    }
    let same = adapter.admit(1, AUTHORITY, 100).unwrap();
    let exec_d = adapter.admit(2, AUTHORITY, 100).unwrap();
    let hidden = adapter.admit(3, AUTHORITY, 100).unwrap();
    let blind = adapter.admit(4, AUTHORITY, 100).unwrap();
    let dead = adapter.admit(5, AUTHORITY, 100).unwrap();
    let late = adapter.admit(6, AUTHORITY, 200).unwrap();
    source.exec(2, 200, "/bin/bar");
    source.hide_exe(3);
    source.blind(4);
    source.kill(5);
    let kept = adapter.revalidate_admitted_before(200);
    assert_eq!(kept, HashSet::from([same]));
    for absent in [exec_d, hidden, blind, dead, late] {
        assert!(!kept.contains(&absent));
    }
    // An incarnation retired by the scan lane is never revalidated.
    adapter.reconcile(&BTreeSet::from([1, 2, 3, 4, 6]), &mut |_| AUTHORITY, 250);
    assert!(adapter.record(exec_d).unwrap().retired);
    let kept = adapter.revalidate_admitted_before(300);
    assert!(kept.contains(&same) && kept.contains(&late));
    assert!(!kept.contains(&exec_d), "{kept:?}");
}

#[test]
pub(super) fn counted_use_stages_absolute_counts_with_pass_resolution_recency() {
    // C7 C4: a bound pair's count is an absolute saturating lower
    // bound; only a strict advance moves the count or last-seen, so
    // recency is never faked by a re-observed count.
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[("/lib/a.so", 11, AdmissionState::Admitted)],
    );
    registry.note_counted_use(None, CallerId(0), &keys[0], 5, 100, 200, 0);
    registry.publish();
    let edge = edge_of(&registry, CallerId(0), &keys[0]);
    assert_eq!(edge.entry_count, 5);
    assert!(!edge.entry_saturated);
    assert_eq!(edge.entry_first_seen_ns, Some(100));
    assert_eq!(edge.entry_last_seen_ns, Some(200));
    assert_eq!(
        registry.coverage(edge),
        UseCoverage::Counted {
            since_ns: 100,
            lossy: false,
            pid_exit: false
        }
    );
    assert_eq!(registry.entry_observation(edge), EntryObservation::Observed);
    // A strict advance moves the count and last-seen; first-seen is
    // the earliest first record.
    registry.note_counted_use(None, CallerId(0), &keys[0], 9, 100, 300, 0);
    registry.publish();
    let edge = edge_of(&registry, CallerId(0), &keys[0]);
    assert_eq!(edge.entry_count, 9);
    assert_eq!(edge.entry_first_seen_ns, Some(100));
    assert_eq!(edge.entry_last_seen_ns, Some(300));
    // A stale re-read changes nothing: no regression, no recency.
    registry.note_counted_use(None, CallerId(0), &keys[0], 7, 100, 400, 0);
    registry.publish();
    let edge = edge_of(&registry, CallerId(0), &keys[0]);
    assert_eq!(edge.entry_count, 9);
    assert_eq!(edge.entry_last_seen_ns, Some(300));
    // An equal count re-observed later is not activity either.
    registry.note_counted_use(None, CallerId(0), &keys[0], 9, 100, 500, 0);
    registry.publish();
    let edge = edge_of(&registry, CallerId(0), &keys[0]);
    assert_eq!(edge.entry_count, 9);
    assert_eq!(edge.entry_last_seen_ns, Some(300));
}

#[test]
pub(super) fn thirty_two_first_installs_on_one_edge_yield_one() {
    // One counter read 32 times at one call has one call. Only the first
    // sight sets recency.
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[("/lib/a.so", 11, AdmissionState::Admitted)],
    );
    for pair in 0..32 {
        registry.note_counted_use(None, CallerId(0), &keys[0], 1, 100, 200 + pair, 0);
    }
    registry.publish();
    let edge = edge_of(&registry, CallerId(0), &keys[0]);
    assert_eq!(edge.entry_count, 1);
    assert_eq!(edge.entry_first_seen_ns, Some(100));
    assert_eq!(edge.entry_last_seen_ns, Some(200));
}

#[test]
pub(super) fn overlapping_demoted_growth_contributes_one_unit() {
    // G21: demoted growth merges overlapping numeric intervals per
    // (caller, module), so 32 identical (1,2] segments in one
    // publication add one unit, not 32.
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[("/lib/a.so", 11, AdmissionState::Admitted)],
    );
    registry.note_counted_use(None, CallerId(0), &keys[0], 1, 100, 200, 0);
    registry.publish();
    assert_eq!(edge_of(&registry, CallerId(0), &keys[0]).entry_count, 1);
    for pair in 0..32 {
        registry.note_counted_use(None, CallerId(0), &keys[0], 1, 300 + pair, 400 + pair, 1);
    }
    registry.publish();
    let edge = edge_of(&registry, CallerId(0), &keys[0]);
    assert_eq!(edge.entry_count, 2);
}

#[test]
pub(super) fn disjoint_demoted_growth_accumulates() {
    // G21: disjoint segments in one publication (a mid-publish rebase)
    // all accumulate: (1,2] plus (2,3] on an edge at 1 yields 3.
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[("/lib/a.so", 11, AdmissionState::Admitted)],
    );
    registry.note_counted_use(None, CallerId(0), &keys[0], 1, 100, 200, 0);
    registry.publish();
    registry.note_counted_use(None, CallerId(0), &keys[0], 1, 300, 400, 1);
    registry.note_counted_use(None, CallerId(0), &keys[0], 1, 310, 410, 2);
    registry.publish();
    let edge = edge_of(&registry, CallerId(0), &keys[0]);
    assert_eq!(edge.entry_count, 3);
}

#[test]
pub(super) fn repeated_first_sight_rereads_change_nothing() {
    // G21: equal-or-less re-reads change nothing, even across 32 pairs
    // and repeated publications: no count growth, no recency shift.
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[("/lib/a.so", 11, AdmissionState::Admitted)],
    );
    for pair in 0..32 {
        registry.note_counted_use(None, CallerId(0), &keys[0], 1, 100, 200 + pair, 0);
    }
    registry.publish();
    for pair in 0..32 {
        registry.note_counted_use(None, CallerId(0), &keys[0], 1, 100, 500 + pair, 0);
    }
    registry.publish();
    let edge = edge_of(&registry, CallerId(0), &keys[0]);
    assert_eq!(edge.entry_count, 1);
    assert_eq!(edge.entry_last_seen_ns, Some(200));
}

#[test]
pub(super) fn split_proof_publications_increment_per_proof_bearing_publish() {
    // G21 publication recurrence: 32 terminal proofs (659,660] staged
    // together yield B=1 (overlap). Split across N proof-bearing
    // publications they yield B=N, one unit per publication — never a
    // loose range.
    for (batches, expected) in [(vec![32], 1), (vec![16, 16], 2), (vec![1; 32], 32)] {
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[("/lib/b.so", 12, AdmissionState::Admitted)],
        );
        for batch in batches {
            for _ in 0..batch {
                registry.note_counted_use(None, CallerId(0), &keys[0], 1, 900, 910, 659);
            }
            registry.publish();
        }
        let edge = edge_of(&registry, CallerId(0), &keys[0]);
        assert_eq!(edge.entry_count, expected);
    }
}

#[test]
pub(super) fn counted_use_saturates_at_the_edge_cap() {
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[("/lib/a.so", 11, AdmissionState::Admitted)],
    );
    registry.note_counted_use(
        None,
        CallerId(0),
        &keys[0],
        MAX_EDGE_ENTRY_COUNT,
        100,
        200,
        0,
    );
    registry.publish();
    let edge = edge_of(&registry, CallerId(0), &keys[0]);
    assert_eq!(edge.entry_count, MAX_EDGE_ENTRY_COUNT);
    assert!(edge.entry_saturated);
    assert_eq!(edge.entry_last_seen_ns, Some(200));
}

#[test]
pub(super) fn zero_counted_use_stages_nothing() {
    // Counted needs a count ≥ 1: a bound row that reports zero (only
    // scripted rows do; BPF inserts at one) leaves the edge to its
    // witness.
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[("/lib/a.so", 11, AdmissionState::Admitted)],
    );
    registry.note_bound_witness(CallerId(0), vec![keys[0].clone()], 100);
    registry.note_counted_use(None, CallerId(0), &keys[0], 0, 100, 200, 0);
    registry.publish();
    let edge = edge_of(&registry, CallerId(0), &keys[0]);
    assert_eq!(edge.entry_count, 0);
    assert_eq!(edge.entry_first_seen_ns, None);
    assert_eq!(edge.entry_last_seen_ns, None);
    assert_eq!(
        registry.coverage(edge),
        UseCoverage::Witnessed { first_ns: 100 }
    );
}

#[test]
pub(super) fn counted_use_is_history_for_a_retired_caller_but_never_invents_an_edge() {
    // Like a witness (and unlike a live entry delta), a bound row's
    // count stages for a retired caller: the use predates the exit.
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[("/lib/a.so", 11, AdmissionState::Admitted)],
    );
    registry.retire_caller(CallerId(0), "exited".into(), 150);
    registry.note_counted_use(None, CallerId(0), &keys[0], 4, 100, 140, 0);
    registry.publish();
    let edge = edge_of(&registry, CallerId(0), &keys[0]);
    assert_eq!(edge.entry_count, 4);
    assert_eq!(edge.entry_last_seen_ns, Some(140));
    // Without a mapping edge the count is dropped with one memoized
    // gap, however often the refresh repeats it.
    let missing = ModuleKey::known(
        crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 99),
        Some("sha0099".into()),
    );
    registry.note_counted_use(None, CallerId(0), &missing, 4, 100, 140, 0);
    registry.publish();
    registry.note_counted_use(None, CallerId(0), &missing, 6, 100, 150, 0);
    registry.publish();
    assert_eq!(registry.gaps().len(), 1);
    assert_eq!(
        registry.gaps()[0].subject,
        "usage coverage without mapping evidence"
    );
}

#[test]
pub(super) fn pairs_uncounted_demotes_watches_and_keeps_positives() {
    // C7 C4: once a pair insert fails, absence proves nothing: every
    // ongoing watch reads `uncounted`, positives stand, and a frozen
    // interval stands.
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[
            ("/lib/a.so", 11, AdmissionState::Admitted),
            ("/lib/b.so", 12, AdmissionState::Admitted),
            ("/lib/c.so", 13, AdmissionState::Admitted),
            ("/lib/d.so", 14, AdmissionState::Admitted),
        ],
    );
    registry.note_coverage(
        CallerId(0),
        &keys[0],
        CoverageNote::Watched { since_ns: 100 },
    );
    registry.note_coverage(
        CallerId(0),
        &keys[1],
        CoverageNote::Watched { since_ns: 100 },
    );
    registry.note_bound_witness(CallerId(0), vec![keys[2].clone()], 110);
    registry.note_counted_use(None, CallerId(0), &keys[3], 5, 100, 140, 0);
    registry.publish();
    let evidence: std::sync::Arc<str> = "CALLER_EVIDENCE[2] PairInsertFailure rose 0->1".into();
    registry.note_pairs_uncounted(evidence.clone(), 140);
    registry.publish();
    for key in &keys[0..2] {
        let watched = edge_of(&registry, CallerId(0), key);
        assert_eq!(
            registry.coverage(watched),
            UseCoverage::Unknown(UnknownReason::Uncounted(evidence.clone())),
            "{key:?}"
        );
    }
    let witnessed = edge_of(&registry, CallerId(0), &keys[2]);
    assert_eq!(
        registry.coverage(witnessed),
        UseCoverage::Witnessed { first_ns: 110 }
    );
    let counted = edge_of(&registry, CallerId(0), &keys[3]);
    assert!(matches!(
        registry.coverage(counted),
        UseCoverage::Counted { .. }
    ));
    assert!(
        registry
            .gaps()
            .iter()
            .any(|gap| gap.subject == "usage coverage pair insert failure"),
        "{:?}",
        registry.gaps()
    );
    assert_eq!(UnknownReason::Uncounted(evidence).code(), "uncounted");
}

#[test]
pub(super) fn pairs_uncounted_leaves_an_interval_frozen_before_the_evidence() {
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[("/lib/a.so", 11, AdmissionState::Admitted)],
    );
    registry.note_coverage(
        CallerId(0),
        &keys[0],
        CoverageNote::Watched { since_ns: 100 },
    );
    registry.publish();
    registry.note_watch_end("stopping", 120);
    registry.publish();
    registry.note_pairs_uncounted(Arc::from("CALLER_EVIDENCE[2] PairInsertFailure rose"), 140);
    registry.publish();
    let edge = edge_of(&registry, CallerId(0), &keys[0]);
    assert!(
        matches!(
            registry.coverage(edge),
            UseCoverage::WatchedNoUse {
                until_ns: Some(120),
                ..
            }
        ),
        "an interval frozen before the evidence stands: {:?}",
        registry.coverage(edge)
    );
}

#[test]
pub(super) fn uncounted_reason_codes_detail_and_text() {
    let reason = UnknownReason::Uncounted("CALLER_EVIDENCE[2] PairInsertFailure rose".into());
    assert_eq!(reason.code(), "uncounted");
    assert_eq!(
        reason.detail(),
        Some("CALLER_EVIDENCE[2] PairInsertFailure rose")
    );
    assert!(reason.text().starts_with("uncounted"), "{}", reason.text());
}
