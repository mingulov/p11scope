
#[test]
fn cgroup_native_owner_same_binary_exec_refuses_activation() {
    // Leg 1 (exec refusal): a same-binary re-exec the scan lane cannot
    // see must still refuse activation. The permit and the pidfd stay
    // green while the image advanced, so only the native image veto
    // stands between the commit and the wrong image.
    let mut scene = ScopedNativeScene::new();
    let first_seen = scene
        .coordinator
        .adapter()
        .record(scene.caller)
        .unwrap()
        .first_seen_ns;
    scene.stage_child_exec(first_seen + 1);
    let acquired = scene.set_scripted_acquisition(&[(1, 41, 1)]);
    let completion = scene.commit_membership_pass(false);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(
        completion.scan_callers, 1,
        "the final sample granted its permit"
    );
    assert_eq!(scene.coordinator.owner_of(scene.caller), None);
    assert_eq!(
        scene
            .coordinator
            .adapter()
            .record(scene.caller)
            .unwrap()
            .authority,
        ImageAuthority::ScanPinned,
        "the scan fallback stands: no exact authority for an ended image"
    );
    scene.assert_conserved_physical_use();
    // Forward-pins, flipped by the commit path: the veto fires before
    // any acquisition, and the refusal is a named gap, not silence.
    assert_eq!(
        acquired.borrow().calls(),
        0,
        "the image veto fires before any acquisition"
    );
    assert!(
        scene.coordinator.registry().gaps().iter().any(|gap| {
            gap.subject == "native owner activation refused"
                && gap.reason.contains("expected native image")
        }),
        "an ended image refuses by name: {:?}",
        scene
            .coordinator
            .registry()
            .gaps()
            .iter()
            .map(|gap| gap.subject.clone())
            .collect::<Vec<_>>()
    );

    // Leg 2 (positive control): the same scene without the exec
    // activates. RED pre-fix.
    let mut control = ScopedNativeScene::new();
    let acquired = control.set_scripted_acquisition(&[
        (1, 41, 1),
        (2, 41, 1),
        (3, 41, 1),
        (4, 41, 1),
        (5, 41, 1),
    ]);
    let completion = control.commit_membership_pass(false);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    let owner = control
        .coordinator
        .owner_of(control.caller)
        .expect("control: a stable member with no exec activates");
    let epochs = control
        .coordinator
        .engine
        .inventory_owner_epochs(owner)
        .unwrap();
    assert_eq!(
        epochs.image_state,
        super::super::inventory::ImageCheck::Exact
    );
    assert!(epochs.complete.is_some());
    assert_eq!(acquired.borrow().calls(), 5);
}

#[test]
fn cgroup_native_owner_cross_domain_alias_activates_exact_domain() {
    // Leg 1 (alias discrimination): a second domain settles the
    // coincident ticket as its own image; activation must still bind
    // the scene domain's exact image, never the alias. RED pre-fix.
    let mut scene = ScopedNativeScene::new();
    let alias = NativeDomainId::mint();
    scene.settle_alias_domain(alias, 41, 5);
    let acquired = scene.set_scripted_acquisition(&[
        (1, 41, 1),
        (2, 41, 1),
        (3, 41, 1),
        (4, 41, 1),
        (5, 41, 1),
    ]);
    let completion = scene.commit_membership_pass(false);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    let owner = scene
        .coordinator
        .owner_of(scene.caller)
        .expect("a settled exact image activates despite a settled cross-domain alias");
    let authority = scene
        .coordinator
        .adapter()
        .record(scene.caller)
        .unwrap()
        .authority;
    let ImageAuthority::NativeExact { image } = authority else {
        panic!("activation installs native-exact authority, not {authority:?}");
    };
    assert!(
        image.belongs_to(scene.domain),
        "activation binds the scene domain's image"
    );
    assert!(
        !image.belongs_to(alias),
        "the alias domain's image never activates here"
    );
    let epochs = scene
        .coordinator
        .engine
        .inventory_owner_epochs(owner)
        .unwrap();
    assert_eq!(
        epochs.image_state,
        super::super::inventory::ImageCheck::Exact
    );
    assert!(epochs.complete.is_some());
    assert_eq!(acquired.borrow().calls(), 5);
    // Both settled images keep their physical use, max-wins across
    // domains (two views of the same calls are never summed): the alias pair's 9 surfaces over the
    // scene pair's 7, while activation still binds the scene image.
    let edge = scene
        .coordinator
        .registry()
        .edge(scene.caller, scene.module)
        .unwrap();
    assert_eq!(edge.entry_count, 9);
    assert_eq!(scene.coordinator.registry().witness_census().bound, 2);
    assert_eq!(scene.coordinator.registry().witness_placement().edge, 2);

    // Leg 2 (positive control): no alias, same activation.
    let mut control = ScopedNativeScene::new();
    let acquired = control.set_scripted_acquisition(&[
        (1, 41, 1),
        (2, 41, 1),
        (3, 41, 1),
        (4, 41, 1),
        (5, 41, 1),
    ]);
    let completion = control.commit_membership_pass(false);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    let owner = control
        .coordinator
        .owner_of(control.caller)
        .expect("control: a stable member with no alias activates");
    let epochs = control
        .coordinator
        .engine
        .inventory_owner_epochs(owner)
        .unwrap();
    assert_eq!(
        epochs.image_state,
        super::super::inventory::ImageCheck::Exact
    );
    assert!(epochs.complete.is_some());
    assert_eq!(acquired.borrow().calls(), 5);
}

#[test]
fn cgroup_native_owner_finished_domain_refuses_activation() {
    // Leg 1 (finish refusal): a finished domain cannot supply fresh
    // owner authority even though its old binding stays for history.
    // A scripted observation sits ready but must never be consumed.
    let mut scene = ScopedNativeScene::new();
    let now_ns = crate::discovery::caller_registry::now_ns();
    let receipt = scene.coordinator.stage_native(
        NativeBatch::Finish {
            domain: scene.domain,
        },
        &mut scene.identity,
        now_ns,
    );
    assert!(receipt.events.is_empty(), "{:?}", receipt.events);
    assert!(
        scene
            .coordinator
            .binder
            .holds_image(scene.domain, scene.caller),
        "finish keeps the old binding for history"
    );
    let acquired = scene.set_scripted_acquisition(&[(1, 41, 1)]);
    let completion = scene.commit_membership_pass(false);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(
        completion.scan_callers, 1,
        "the final sample granted its permit"
    );
    assert_eq!(scene.coordinator.owner_of(scene.caller), None);
    scene.assert_conserved_physical_use();
    // Forward-pins, flipped by the commit path.
    assert_eq!(
        acquired.borrow().calls(),
        0,
        "a finished domain vetoes before any acquisition"
    );
    assert!(
        scene.coordinator.registry().gaps().iter().any(|gap| {
            gap.subject == "native owner activation refused"
                && gap.reason.contains("expected native image")
        }),
        "a finished domain refuses by name: {:?}",
        scene
            .coordinator
            .registry()
            .gaps()
            .iter()
            .map(|gap| gap.subject.clone())
            .collect::<Vec<_>>()
    );

    // Leg 2 (acquisition failure): without finish, a failed
    // observation refuses after exactly one attempt, never a retry.
    let mut failed = ScopedNativeScene::new();
    let mut source = ScriptedAcquisition::new(failed.domain);
    source.script_fail("lens cap on");
    let shared = Rc::new(RefCell::new(source));
    failed.acquisition = Some(SharedAcquisition(Rc::clone(&shared)));
    let completion = failed.commit_membership_pass(false);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(failed.coordinator.owner_of(failed.caller), None);
    assert_eq!(
        shared.borrow().calls(),
        1,
        "one genuine attempt, never a retry storm"
    );
    assert!(
        failed.coordinator.registry().gaps().iter().any(|gap| {
            gap.subject == "native owner activation refused"
                && gap.reason.contains("observation unavailable")
        }),
        "a failed observation refuses by name: {:?}",
        failed
            .coordinator
            .registry()
            .gaps()
            .iter()
            .map(|gap| gap.subject.clone())
            .collect::<Vec<_>>()
    );

    // Leg 3 (no acquisition): without any handle the scan fallback
    // stands with the standing unavailable disclosure the installed
    // H6 consumer recognizes, never a silent skip.
    let mut bare = ScopedNativeScene::new();
    let completion = bare.commit_membership_pass(false);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(bare.coordinator.owner_of(bare.caller), None);
    assert!(
        bare.coordinator.registry().gaps().iter().any(|gap| {
            gap.subject == "native owner activation unavailable"
                && gap.reason
                    == "no image acquisition handle is installed; scan-pinned fallback retained"
        }),
        "a missing handle discloses itself: {:?}",
        bare.coordinator
            .registry()
            .gaps()
            .iter()
            .map(|gap| gap.subject.clone())
            .collect::<Vec<_>>()
    );

    // Leg 4 (positive control): an unfinished domain with a working
    // handle activates. RED pre-fix when the refusal legs pass.
    let mut control = ScopedNativeScene::new();
    let acquired = control.set_scripted_acquisition(&[
        (1, 41, 1),
        (2, 41, 1),
        (3, 41, 1),
        (4, 41, 1),
        (5, 41, 1),
    ]);
    let completion = control.commit_membership_pass(false);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    let owner = control
        .coordinator
        .owner_of(control.caller)
        .expect("control: an unfinished domain activates");
    let epochs = control
        .coordinator
        .engine
        .inventory_owner_epochs(owner)
        .unwrap();
    assert_eq!(
        epochs.image_state,
        super::super::inventory::ImageCheck::Exact
    );
    assert!(epochs.complete.is_some());
    assert_eq!(acquired.borrow().calls(), 5);
}

#[test]
fn cgroup_native_owner_reused_generation_never_inherits_native_image() {
    // A new generation under observation must never inherit the old
    // image's native authority. Same PID numbers cannot be forced
    // deterministically from userspace, so the twin kills the settled
    // child and admits a successor generation: the commit keys on
    // (caller, generation), never on PID numbers — the same-number
    // veto itself is pinned by the binder unit twin
    // `expected_owner_image_rejects_replaced_live_caller_at_same_pid`.
    // Leg 1: the settled child activates. RED pre-fix.
    let mut scene = ScopedNativeScene::new();
    let acquired = scene.set_scripted_acquisition(&[
        (1, 41, 1),
        (2, 41, 1),
        (3, 41, 1),
        (4, 41, 1),
        (5, 41, 1),
    ]);
    let completion = scene.commit_membership_pass(false);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    let _first_owner = scene
        .coordinator
        .owner_of(scene.caller)
        .expect("leg 1: the settled child activates before the reuse");
    assert_eq!(acquired.borrow().calls(), 5);

    // Leg 2: the settled child dies; a successor generation arrives
    // under observation and must start scan-pinned, bound to no image.
    let dead_pid = scene.kill_child();
    assert_ne!(dead_pid, 0);
    let successor = scene.spawn_second_child("ready-b");
    let successor_pid = successor.id();
    scene.child = Some(successor);
    scene.rewrite_membership(&[successor_pid]);
    let completion = scene.commit_membership_pass_for(None, successor_pid, PassAction::Stable);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(
        completion.admitted, 1,
        "the successor generation is admitted"
    );
    assert_eq!(completion.scan_callers, 1);
    let successor_caller = scene
        .coordinator
        .adapter()
        .live_id(successor_pid)
        .expect("the successor generation is admitted");
    assert_ne!(
        successor_caller, scene.caller,
        "a new generation is a new caller, whatever number it carries"
    );
    assert_eq!(
        scene
            .coordinator
            .adapter()
            .record(successor_caller)
            .unwrap()
            .authority,
        ImageAuthority::ScanPinned,
        "the successor starts scan-pinned: it inherits no native image"
    );
    assert_eq!(scene.coordinator.owner_of(successor_caller), None);
    assert!(
        scene
            .coordinator
            .adapter()
            .record(scene.caller)
            .unwrap()
            .retired,
        "the dead generation retires"
    );
    assert_eq!(
        scene.coordinator.owner_of(scene.caller),
        None,
        "the dead caller's owner is suspended on the next complete pass"
    );
    assert!(
        scene.coordinator.registry().gaps().iter().any(|gap| {
            gap.subject == "native owner suspended"
                && gap.caller == Some(scene.caller)
                && gap.pid == Some(dead_pid)
                && gap.reason == "the caller retired; its native owner was released"
        }),
        "the suspend reports by name: {:?}",
        scene
            .coordinator
            .registry()
            .gaps()
            .iter()
            .map(|gap| (gap.subject.clone(), gap.reason.clone()))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        scene.coordinator.registry().witness_census().bound,
        1,
        "the settled row stays bound for history"
    );
    assert!(
        scene.coordinator.registry().gaps().iter().all(|gap| {
            gap.subject != "native owner activation refused" || gap.pid != Some(successor_pid)
        }),
        "a fresh pid is not a candidate: no refusal spam, silence is honest"
    );

    // Leg 3: a further pass finds the successor with a caller but no
    // settled image, and refuses it by name. The veto fires before
    // any acquisition, so the exhausted script stays untouched.
    let completion =
        scene.commit_membership_pass_for(Some(successor_caller), successor_pid, PassAction::Stable);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(scene.coordinator.owner_of(successor_caller), None);
    assert!(
        scene.coordinator.registry().gaps().iter().any(|gap| {
            gap.subject == "native owner activation refused"
                && gap.pid == Some(successor_pid)
                && gap.reason.contains("expected native image")
        }),
        "the unsettled successor refuses by name: {:?}",
        scene
            .coordinator
            .registry()
            .gaps()
            .iter()
            .map(|gap| gap.subject.clone())
            .collect::<Vec<_>>()
    );
}

// --- Second-pass residual twins -------------------------------------------
// R1 reads no provider metadata after the final sample; R2 defers the
// second prepared member of a transaction; R3 keeps the standing
// deferral disclosure on the handle-less path; R4 publishes engine
// revisions dirtied by refused work. The extra negatives pin the
// (permit, incomplete-transaction) fence branch and the fresh
// observation mismatch rollback at activation.

use std::collections::BTreeSet;
use std::path::Path;

/// Provider metadata reads around one observed pass, tagged by the
/// transaction's final membership sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MetadataReads {
    pre_sample: u64,
    post_sample: u64,
}

/// Kill and reap the owned fixture child named by `pid` from
/// inside a commit hook: the synchronous reap makes later
/// liveness checks in the same commit observe the death
/// deterministically.
fn kill_and_reap_owned_child(pid: u32) {
    // SAFETY: pid named the scene's owned child; ESRCH/ECHILD
    // mean it is already gone.
    unsafe {
        libc::kill(pid as libc::pid_t, libc::SIGKILL);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let mut status = 0;
            let waited = libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG);
            if waited == pid as libc::pid_t || waited < 0 {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "killed fixture child did not reap"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }
}
