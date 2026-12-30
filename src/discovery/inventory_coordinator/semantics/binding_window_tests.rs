//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_coordinator/semantics.rs

use super::*;

fn windowed_set(count: u32) -> SemanticBindingSet {
    let domain = NativeDomainId::mint();
    let pin = Arc::new(PidPin::test_proc_only(1234));
    let module = ModuleKey::known(
        crate::discovery::identity::KernelFileIdentity::scripted(7, 7, 777),
        None,
    );
    let mut set = SemanticBindingSet::new();
    for index in 0..count {
        set.insert(SemanticCallerBinding::scripted(
            CallerId(index),
            module.clone(),
            domain,
            ImageIdentity {
                task_cookie: u64::from(index),
                exec_id: 1,
            },
            pin.clone(),
        ))
        .unwrap();
    }
    set
}

fn window_callers(set: &mut SemanticBindingSet, limit: usize) -> Vec<CallerId> {
    set.windowed(limit)
        .iter()
        .map(|binding| binding.caller())
        .collect()
}

#[test]
fn windowed_rotation_serves_every_binding_within_full_cycle() {
    // 3:1 population/quantum: three 1024-windows must cover all 3072
    // bindings, so the last block is served within three windows.
    let mut set = windowed_set(3072);
    let mut served = std::collections::BTreeSet::new();
    for _ in 0..3 {
        served.extend(window_callers(&mut set, 1024));
    }
    assert!(
        served.contains(&CallerId(2048)),
        "block 2 starves: only {} of 3072 bindings served in 3 windows",
        served.len()
    );
    assert_eq!(served.len(), 3072);
}

#[test]
fn windowed_full_set_is_order_neutral() {
    let mut set = windowed_set(8);
    assert_eq!(window_callers(&mut set, 2), vec![CallerId(0), CallerId(1)]);
    let all = window_callers(&mut set, 8);
    assert_eq!(
        all,
        (0..8).map(CallerId).collect::<Vec<_>>(),
        "the full window serves insertion order"
    );
    assert_eq!(
        window_callers(&mut set, 2),
        vec![CallerId(2), CallerId(3)],
        "rotation continues where it left off: the full window stole no turn"
    );
}

#[test]
fn only_a_different_cookie_of_the_bound_domain_proves_another_caller() {
    let domain = NativeDomainId::mint();
    let image = |task_cookie| ImageIdentity {
        task_cookie,
        exec_id: 1,
    };
    let empty = SemanticBindingSet::new();
    assert!(
        !empty.proves_unbound_caller(domain, image(5)),
        "no bound caller: nothing to prove against, keep the barrier"
    );
    let unknown_bound = windowed_set(3);
    let bound = unknown_bound.at(0).unwrap().domain();
    assert!(
        !unknown_bound.proves_unbound_caller(bound, image(99)),
        "a bound caller without a known image could own any call"
    );
    let mut set = SemanticBindingSet::new();
    for cookie in 1..=3u64 {
        set.insert(SemanticCallerBinding::scripted(
            CallerId(cookie as u32),
            ModuleKey::known(
                crate::discovery::identity::KernelFileIdentity::scripted(7, 7, 777),
                None,
            ),
            bound,
            image(cookie),
            Arc::new(PidPin::test_proc_only(1234)),
        ))
        .unwrap();
    }
    assert!(set.proves_unbound_caller(bound, image(99)));
    assert!(
        !set.proves_unbound_caller(bound, image(0)),
        "an unknown image could be the bound caller"
    );
    assert!(
        !set.proves_unbound_caller(bound, image(2)),
        "the bound caller's own image barriers"
    );
    assert!(
        !set.proves_unbound_caller(
            bound,
            ImageIdentity {
                task_cookie: 2,
                exec_id: 9,
            }
        ),
        "an exec keeps the cookie and still matches"
    );
    assert!(
        !set.proves_unbound_caller(domain, image(99)),
        "a binding of another domain is another ticket space"
    );
    // Admission history is part of the proof: a same-domain history
    // with another cookie keeps the proof, one holding the call's
    // cookie or one from another domain barriers.
    let history = |domain, cookie| SemanticAdmissionHistory {
        domain,
        image: image(cookie),
        incarnation: 1,
        generation: crate::inspect_system::MemberGeneration {
            start_time: None,
            exe: None,
        },
        pin: Arc::new(PidPin::test_proc_only(1234)),
        initial_scope_cut: false,
        pending_gap: None,
    };
    set.admission_images
        .insert(CallerId(20), history(bound, 55));
    assert!(
        set.proves_unbound_caller(bound, image(99)),
        "a different same-domain history keeps the proof"
    );
    set.admission_images
        .insert(CallerId(21), history(bound, 99));
    assert!(
        !set.proves_unbound_caller(bound, image(99)),
        "a history entry holding the call's cookie could be that caller"
    );
    set.admission_images.remove(&CallerId(21));
    set.admission_images
        .insert(CallerId(22), history(domain, 56));
    assert!(
        !set.proves_unbound_caller(bound, image(99)),
        "a history entry of another domain is another ticket space"
    );
}

fn refused_proof_image(task_cookie: u64, exec_id: u64) -> ImageIdentity {
    ImageIdentity {
        task_cookie,
        exec_id,
    }
}

fn refused_proof_history(
    domain: NativeDomainId,
    task_cookie: u64,
    exec_id: u64,
) -> SemanticAdmissionHistory {
    SemanticAdmissionHistory {
        domain,
        image: refused_proof_image(task_cookie, exec_id),
        incarnation: 1,
        generation: crate::inspect_system::MemberGeneration {
            start_time: None,
            exe: None,
        },
        pin: Arc::new(PidPin::test_proc_only(1234)),
        initial_scope_cut: false,
        pending_gap: None,
    }
}

fn refused_proof_bind(
    set: &mut SemanticBindingSet,
    caller: u32,
    domain: NativeDomainId,
    task_cookie: u64,
    exec_id: u64,
) {
    set.insert(SemanticCallerBinding::scripted(
        CallerId(caller),
        ModuleKey::known(
            crate::discovery::identity::KernelFileIdentity::scripted(7, 7, 777),
            None,
        ),
        domain,
        refused_proof_image(task_cookie, exec_id),
        Arc::new(PidPin::test_proc_only(1234)),
    ))
    .unwrap();
}

#[test]
fn refused_proof_needs_every_same_cookie_history_refused() {
    // The candidate (77, 3) and its exec successor (77, 9) are
    // refused; an older same-cookie exec (77, 5) stays unrefused.
    // One unrefused same-cookie admission-history entry must fail
    // the proof even when the same-cookie binding is refused.
    let domain = NativeDomainId::mint();
    let refused = |candidate: ImageIdentity| candidate.task_cookie == 77 && candidate.exec_id != 5;
    let mut set = SemanticBindingSet::new();
    refused_proof_bind(&mut set, 1, domain, 77, 9);
    set.admission_images
        .insert(CallerId(20), refused_proof_history(domain, 77, 9));
    assert!(
        set.proves_refused_other_caller(domain, refused_proof_image(77, 3), refused),
        "a refused candidate with every same-cookie binding and history refused proves"
    );
    set.admission_images
        .insert(CallerId(21), refused_proof_history(domain, 77, 5));
    assert!(
        !set.proves_refused_other_caller(domain, refused_proof_image(77, 3), refused),
        "one unrefused same-cookie history entry keeps the barrier"
    );
    // Same verdict without any same-cookie binding: the history
    // alone blocks.
    let mut lone = SemanticBindingSet::new();
    refused_proof_bind(&mut lone, 2, domain, 41, 1);
    lone.admission_images
        .insert(CallerId(20), refused_proof_history(domain, 77, 5));
    assert!(
        !lone.proves_refused_other_caller(domain, refused_proof_image(77, 3), refused),
        "an unrefused same-cookie history blocks with no same-cookie binding"
    );
}

#[test]
fn refused_proof_needs_the_candidate_image_refused() {
    // Every same-cookie binding and history entry is refused, but
    // the shed's own image (77, 3) is not: the proof must fail, so
    // the shed barriers instead of disposing.
    let domain = NativeDomainId::mint();
    let refused = |candidate: ImageIdentity| candidate == refused_proof_image(77, 9);
    let mut set = SemanticBindingSet::new();
    refused_proof_bind(&mut set, 1, domain, 77, 9);
    set.admission_images
        .insert(CallerId(20), refused_proof_history(domain, 77, 9));
    assert!(
        !set.proves_refused_other_caller(domain, refused_proof_image(77, 3), refused),
        "an unrefused candidate never proves, however refused its cookie-mates are"
    );
    assert!(
        set.proves_refused_other_caller(domain, refused_proof_image(77, 9), refused),
        "the refused image itself still proves against the same set"
    );
}

/// D3: the (domain, image) index serves every find — 64
/// bindings, each found by its image (the per-call
/// differential proves index == scan throughout); folded
/// releases drop their keys while survivors keep resolving
/// across the swap-move; retiring the domain drops all keys.
#[test]
fn image_index_serves_finds_across_mutations() {
    let mut set = windowed_set(64);
    let domain = set.at(0).unwrap().domain();
    let image = |cookie| ImageIdentity {
        task_cookie: cookie,
        exec_id: 1,
    };
    for cookie in 0..64u64 {
        assert_eq!(
            set.find_by_image(domain, image(cookie))
                .map(|binding| binding.caller()),
            Some(CallerId(cookie as u32)),
            "cookie {cookie} resolves"
        );
    }
    assert!(
        set.find_by_image(domain, image(999)).is_none(),
        "an unbound image misses"
    );
    // Fold out the even callers: their keys drop, odds keep
    // resolving across the swap-moves.
    let mut pins = Vec::new();
    for cookie in (0..64u64).step_by(2) {
        assert!(set.foldable(CallerId(cookie as u32)));
        set.release_folded_caller(CallerId(cookie as u32), &mut pins);
    }
    assert_eq!(set.len(), 32, "half the bindings released");
    for cookie in 0..64u64 {
        let found = set
            .find_by_image(domain, image(cookie))
            .map(|binding| binding.caller());
        if cookie % 2 == 0 {
            assert!(found.is_none(), "folded cookie {cookie} misses");
        } else {
            assert_eq!(
                found,
                Some(CallerId(cookie as u32)),
                "kept cookie {cookie} resolves"
            );
        }
    }
    // Retire the domain: every key drops.
    let retired = set.retire_domain(domain);
    assert_eq!(retired.len(), 32, "the survivors retire");
    for cookie in 0..64u64 {
        assert!(
            set.find_by_image(domain, image(cookie)).is_none(),
            "retired cookie {cookie} misses"
        );
    }
}

/// D3 corrective: duplicate (domain, image) bindings are legal
/// (retire and fold shapes file them) — the find returns the
/// first in bindings order, and folding the first promotes the
/// second across the swap-move (the per-call differential
/// proves index == scan throughout).
#[test]
fn image_index_dup_images_resolve_first_across_folds() {
    let domain = NativeDomainId::mint();
    let pin = Arc::new(PidPin::test_proc_only(1234));
    let module = ModuleKey::known(
        crate::discovery::identity::KernelFileIdentity::scripted(7, 7, 777),
        None,
    );
    let image = ImageIdentity {
        task_cookie: 5,
        exec_id: 1,
    };
    let decoy = ImageIdentity {
        task_cookie: 6,
        exec_id: 1,
    };
    let mut set = SemanticBindingSet::new();
    for caller in [10u32, 11, 12, 13] {
        let image = if caller == 13 { decoy } else { image };
        set.insert(SemanticCallerBinding::scripted(
            CallerId(caller),
            module.clone(),
            domain,
            image,
            pin.clone(),
        ))
        .unwrap();
    }
    let find = |set: &SemanticBindingSet, image: ImageIdentity| {
        set.find_by_image(domain, image)
            .map(|binding| binding.caller())
    };
    assert_eq!(
        find(&set, image),
        Some(CallerId(10)),
        "duplicate images resolve first in bindings order"
    );
    assert_eq!(
        find(&set, decoy),
        Some(CallerId(13)),
        "the decoy resolves beside the duplicates"
    );
    let mut pins = Vec::new();
    for (fold, next) in [
        (10u32, Some(CallerId(11))),
        (11, Some(CallerId(12))),
        (12, None),
    ] {
        assert!(set.foldable(CallerId(fold)));
        set.release_folded_caller(CallerId(fold), &mut pins);
        assert_eq!(
            find(&set, image),
            next,
            "folding {fold} promotes the next duplicate"
        );
        assert_eq!(
            find(&set, decoy),
            Some(CallerId(13)),
            "the decoy survives the folds"
        );
    }
}
