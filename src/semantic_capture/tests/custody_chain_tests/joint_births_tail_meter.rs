//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Machine-driven Births-tail meter: the real Joint machine runs
//! its `Births` step over a reseed backlog posed at two
//! populations (more than one stride of queued images, one fat
//! image with more journal keys than a stride) and the visit
//! meters must stay within one stride per step at both sizes.
//! The backlog then drains in an exact number of Births steps.

use super::*;
use p11scope_ebpf_common::ImageIdentity;

/// Births-tail leaf units per Births step (the stride every
/// per-pass drain on this path shares).
const STRIDE: usize = 64;
/// Cookie base of the posed reseed images: far from the fixture's
/// own provider images, so the posed backlog never matches a feed.
const POSED: u64 = 0x7a00_0000;

fn fat_image() -> ImageIdentity {
    ImageIdentity {
        task_cookie: POSED,
        exec_id: 1,
    }
}

fn empty_image(index: u64) -> ImageIdentity {
    ImageIdentity {
        task_cookie: POSED + 1 + index,
        exec_id: 1,
    }
}

/// Prime one Joint provider, then pose the backlog: the fat image
/// first (`keys` journal keys), then `images - 1` images with no
/// journal keys and no observed files.
fn posed_machine(images: u64, keys: u32) -> MachineScene {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    let coordinator = &mut fixture.scene.real.scene.coordinator;
    let fat = fat_image();
    coordinator
        .joint_capture_mut()
        .adapter_mut()
        .pose_image_bucket_for_test(fat.task_cookie, fat.exec_id, keys);
    coordinator.registry_mut().queue_joint_reseed_for_test(fat);
    for index in 0..images - 1 {
        coordinator
            .registry_mut()
            .queue_joint_reseed_for_test(empty_image(index));
    }
    fixture
}

/// Visit readings of one Births step: (registry, instance,
/// journal births) meters.
fn births_step_visits(fixture: &mut MachineScene, seq: u64) -> (usize, usize, usize) {
    fixture
        .scene
        .push(std::process::id(), 0, "C_CreateObject", seq);
    fixture.reach_phase("Births");
    {
        let coordinator = &fixture.scene.real.scene.coordinator;
        coordinator.registry().reset_registry_visits_for_test();
        coordinator.registry().reset_instance_visits_for_test();
        coordinator
            .joint_capture()
            .adapter()
            .reset_births_visits_for_test();
    }
    fixture
        .service(1)
        .expect("the Births step services without refusal");
    assert_eq!(
        fixture.machine.diagnostic_snapshot_for_test().0,
        "Staging",
        "exactly one Births step ran"
    );
    let coordinator = &fixture.scene.real.scene.coordinator;
    (
        coordinator.registry().registry_visits_for_test(),
        coordinator.registry().instance_visits_for_test(),
        coordinator
            .joint_capture()
            .adapter()
            .births_visits_for_test(),
    )
}

/// One Births step over a backlog posed at a small population (130
/// queued images, a 100-key fat image) and at the full caps (1024
/// queued images, a 4096-key fat image) visits at most one stride
/// of journal rows and re-arms no more than one stride of images.
/// Before slicing, the step cleared the whole fat image (100, then
/// 4096 journal visits) and drained the whole queue in one step.
#[test]
fn joint_machine_births_step_visits_stay_within_one_stride() {
    let mut seen: Vec<(usize, usize, usize)> = Vec::new();
    for (images, keys) in [(130u64, 100u32), (1024, 4096)] {
        let mut fixture = posed_machine(images, keys);
        let rearmed_before = fixture.scene.real.lane.reseed_rearm_calls_for_test().len();
        let (registry, instance, births) = births_step_visits(&mut fixture, 2);
        let rearmed = fixture.scene.real.lane.reseed_rearm_calls_for_test().len() - rearmed_before;
        // The fat image heads the queue: its first slice clears one
        // stride of keys and re-arms nothing yet.
        assert_eq!(
            births, STRIDE,
            "one Births step clears exactly one stride of the fat image's {keys} keys"
        );
        assert_eq!(
            rearmed, 0,
            "the fat image's re-arm waits for its clear to finish ({images} queued)"
        );
        seen.push((registry, instance, births));
    }
    assert_eq!(
        seen[0], seen[1],
        "a Births step costs the same at 130 and at 1024 queued images: {seen:?}"
    );
}

/// The small backlog drains in exactly four Births steps: 229
/// leaf units (100 key clears, then 129 empty images at one unit
/// each) at 64 per step re-arm 0, 29, 64 and 37 images.
#[test]
fn joint_machine_births_backlog_drains_in_exact_steps() {
    let mut fixture = posed_machine(130, 100);
    let mut per_step = Vec::new();
    for step in 0..4u64 {
        let before = fixture.scene.real.lane.reseed_rearm_calls_for_test().len();
        let (_, _, births) = births_step_visits(&mut fixture, 2 + step);
        let after = fixture.scene.real.lane.reseed_rearm_calls_for_test().len();
        per_step.push((after - before, births));
    }
    assert_eq!(
        per_step,
        vec![(0, 64), (29, 36), (64, 0), (37, 0)],
        "re-arms and key clears per Births step"
    );
    let order = fixture.scene.real.lane.reseed_rearm_calls_for_test();
    let posed: Vec<ImageIdentity> = order
        .iter()
        .copied()
        .filter(|image| image.task_cookie >= POSED)
        .collect();
    let mut expected = vec![fat_image()];
    expected.extend((0..129).map(empty_image));
    assert_eq!(
        posed, expected,
        "the backlog re-arms in queue order, once each"
    );
    // A fifth step finds the backlog empty.
    let before = order.len();
    let _ = births_step_visits(&mut fixture, 6);
    let after = fixture.scene.real.lane.reseed_rearm_calls_for_test().len();
    assert_eq!(
        fixture.scene.real.lane.reseed_rearm_calls_for_test()[before..after]
            .iter()
            .filter(|image| image.task_cookie >= POSED)
            .count(),
        0,
        "the drained backlog re-arms nothing more"
    );
}

/// The machine's typed record of the first Births step: one full
/// stride of units, all spent on the fat image's key clears.
#[test]
fn joint_machine_births_step_records_one_stride() {
    use crate::discovery::engine::inventory_coordinator::semantics::BIRTHS_TAIL_UNITS_PER_PASS;
    assert_eq!(
        BIRTHS_TAIL_UNITS_PER_PASS, STRIDE,
        "the record pins its stride"
    );
    let mut fixture = posed_machine(130, 100);
    let _ = births_step_visits(&mut fixture, 2);
    let pass = fixture
        .scene
        .real
        .scene
        .coordinator
        .last_births_tail_for_test()
        .expect("the Births step ran the tail")
        .clone();
    assert_eq!(
        (pass.units, pass.cleared, pass.rearm_rows, pass.images_done),
        (STRIDE, STRIDE, 0, 0),
        "the first step spends one stride on the fat image's clears"
    );
    assert_eq!(
        pass.reseed_waiting, 130,
        "the partly cleared fat image waits at the front with the rest"
    );
}

// ---- Coordinator-level tail with a live capture ----
//
// Machine fixtures run a shell lane (no live capture: re-arms and
// re-offers touch no router), so the router fan-out is driven at
// the unit the machine calls, `run_births_tail`, with a real
// capture whose router holds the posed observations.

type Coordinator = crate::discovery::engine::inventory_coordinator::InventoryCoordinator<
    crate::discovery::caller_registry::OsProcessSource,
>;
type BirthReoffer = crate::discovery::engine::inventory_coordinator::semantics::BirthReoffer;
type TailPass = crate::discovery::engine::inventory_coordinator::semantics::BirthsTailPass;

/// Image whose observed files the reseed re-arms (and whose
/// journal keys it clears).
const FAT: ImageIdentity = ImageIdentity {
    task_cookie: 1,
    exec_id: 1,
};
/// Image whose observed files the re-offers evict.
const OFFERED: ImageIdentity = ImageIdentity {
    task_cookie: 2,
    exec_id: 1,
};

fn tail_coordinator() -> Coordinator {
    Coordinator::new(
        crate::attach::Scope::Pid(std::process::id()),
        crate::discovery::hooks::HookRegistry::builtin(),
        Vec::new(),
        vec![],
        crate::discovery::caller_registry::OsProcessSource,
        crate::discovery::caller_registry::RegistryLimits::default_limits(),
    )
    .expect("coordinator builds")
}

/// Observe `files` file slots of `image` on the capture's router.
fn observe_files(capture: &mut SemanticCapture, image: ImageIdentity, files: u32) {
    use crate::attach::image_query::{CompleteEpochs, acquire_test_scan};
    use crate::discovery::instances::{MapRange, ObserveOutcome};
    let router = capture.router_mut_for_test();
    for file in 0..files {
        let base = 0x7f00_0000_0000 + (image.task_cookie << 32) + (u64::from(file) << 16);
        let proof = acquire_test_scan(
            router.domain(),
            image,
            file,
            CompleteEpochs {
                local: 1,
                global: 0,
                fault: 0,
                sticky: 0,
                record_flags: 0,
            },
            vec![
                MapRange::new(base, base + 0x1000, 0, false),
                MapRange::new(base + 0x1000, base + 0x3000, 0x1000, true),
                MapRange::new(base + 0x3000, base + 0x4000, 0x3000, false),
            ],
            router.fence(),
        )
        .expect("scan acquires");
        let (outcome, _) = router.observe(proof);
        assert!(
            matches!(outcome, ObserveOutcome::New),
            "file {file} of {files} mints, got {outcome:?}"
        );
    }
}

/// One live tail scene: `keys` journal keys and `files` observed
/// files on the fat image (queued first), `images - 1` empty
/// queued images behind it, and `reoffers` re-offers naming real
/// observed keys of a second image.
fn live_tail_scene(
    images: u64,
    keys: u32,
    files: u32,
    reoffers: u32,
) -> (Coordinator, SemanticCapture, Vec<BirthReoffer>) {
    let mut coordinator = tail_coordinator();
    let mut capture =
        SemanticCapture::in_domain(NativeDomainId::mint(), TickLimits::default()).unwrap();
    observe_files(&mut capture, FAT, files);
    observe_files(&mut capture, OFFERED, reoffers);
    coordinator
        .joint_capture_mut()
        .adapter_mut()
        .pose_image_bucket_for_test(FAT.task_cookie, FAT.exec_id, keys);
    coordinator.registry_mut().queue_joint_reseed_for_test(FAT);
    for index in 0..images - 1 {
        coordinator
            .registry_mut()
            .queue_joint_reseed_for_test(empty_image(index));
    }
    let offered = (0..reoffers)
        .map(|file| BirthReoffer {
            caller: None,
            image: OFFERED,
            file,
            reason: "joint_birth_registration_Capacity".to_string(),
            transient_pressure: true,
        })
        .collect();
    (coordinator, capture, offered)
}

/// Reset every meter the tail touches.
fn reset_tail_meters(coordinator: &Coordinator, capture: &SemanticCapture) {
    coordinator.registry().reset_registry_visits_for_test();
    coordinator.registry().reset_instance_visits_for_test();
    coordinator
        .joint_capture()
        .adapter()
        .reset_births_visits_for_test();
    capture.router().reset_router_visits_for_test();
}

/// (registry, instance, journal births, router) visit readings.
fn tail_visits(coordinator: &Coordinator, capture: &SemanticCapture) -> [usize; 4] {
    [
        coordinator.registry().registry_visits_for_test(),
        coordinator.registry().instance_visits_for_test(),
        coordinator
            .joint_capture()
            .adapter()
            .births_visits_for_test(),
        capture.router().router_visits_for_test(),
    ]
}

/// Run tail passes until both queues drain; returns every pass's
/// record and its visit readings.
fn drain_tail(
    coordinator: &mut Coordinator,
    capture: &mut SemanticCapture,
    mut reoffers: Vec<BirthReoffer>,
) -> Vec<(TailPass, [usize; 4])> {
    let mut passes = Vec::new();
    loop {
        reset_tail_meters(coordinator, capture);
        let pass = coordinator.run_births_tail(std::mem::take(&mut reoffers), Some(capture));
        let visits = tail_visits(coordinator, capture);
        let idle = pass.units == 0;
        passes.push((pass, visits));
        if idle {
            return passes;
        }
        assert!(
            passes.len() <= 200,
            "the tail drains in a bounded number of passes"
        );
    }
}

/// The gate of record for the Births tail's fan-out: re-offers on
/// real observed keys, a fat image with more journal keys and more
/// observed files than a stride, and more than a stride of queued
/// images, at a small population and at the caps (1024 queued
/// images and re-offers, 4096 keys, 1024 file slots). Every pass
/// spends at most one stride of units, and every meter stays
/// within one stride plus the peek row, at both populations.
#[test]
fn births_tail_pass_visits_stay_within_one_stride_at_both_populations() {
    let mut first = Vec::new();
    for (images, keys, files, reoffers) in
        [(130u64, 100u32, 100u32, 100u32), (1024, 4096, 1024, 1024)]
    {
        let (mut coordinator, mut capture, offered) =
            live_tail_scene(images, keys, files, reoffers);
        let passes = drain_tail(&mut coordinator, &mut capture, offered);
        for (index, (pass, [registry, instance, births, router])) in passes.iter().enumerate() {
            assert!(pass.units <= STRIDE, "pass {index}: {} units", pass.units);
            assert!(
                births <= &STRIDE,
                "pass {index}: {births} journal visits over {keys} keys"
            );
            assert!(
                router <= &(STRIDE + 1),
                "pass {index}: {router} router visits over {files} files"
            );
            assert!(
                registry + instance <= 2 * STRIDE,
                "pass {index}: {registry}+{instance} registry visits"
            );
        }
        let total = |f: fn(&TailPass) -> usize| passes.iter().map(|(p, _)| f(p)).sum::<usize>();
        assert_eq!(
            total(|p| p.reoffers),
            reoffers as usize,
            "every re-offer ran once"
        );
        assert_eq!(
            total(|p| p.cleared),
            keys as usize,
            "every key cleared once"
        );
        assert_eq!(
            total(|p| p.rearm_rows),
            files as usize,
            "every file re-armed once"
        );
        assert_eq!(
            total(|p| p.images_done),
            images as usize,
            "every image finished"
        );
        // Every unit is a leaf row, plus one per empty image; a
        // re-offer spends one plus two per partition (one here).
        let units = (3 * reoffers + keys + files) as usize + (images as usize - 1);
        assert_eq!(total(|p| p.units), units, "units account every leaf");
        assert_eq!(
            passes.len(),
            units.div_ceil(STRIDE) + 1,
            "the backlog drains in exactly ceil({units}/64) passes, then idles"
        );
        // Real evictions: every offered key lost its observation.
        assert_eq!(
            coordinator.joint_birth_funnel().reoffer_armed,
            u64::from(reoffers),
            "every re-offer evicted a real observed key"
        );
        first.push(passes[0].1);
    }
    assert_eq!(
        first[0], first[1],
        "the first pass costs the same at both populations"
    );
}

/// Re-offers leave one unit to a waiting reseed backlog, and the
/// tail clears an image fully before re-arming it. Each re-offer
/// here costs three units (one partition, walked twice).
#[test]
fn births_tail_shares_units_and_clears_before_rearm() {
    let (mut coordinator, mut capture, offered) = live_tail_scene(2, 3, 2, 70);
    let pass = coordinator.run_births_tail(offered, Some(&mut capture));
    assert_eq!(
        (pass.reoffers, pass.cleared, pass.rearm_rows, pass.units),
        (21, 1, 0, 64),
        "21 re-offers (63 units), then one unit to the waiting reseed"
    );
    assert_eq!(pass.reoffers_waiting, 49);
    assert!(
        pass.rearm_started.is_empty(),
        "no re-arm before the clear ends"
    );
    let passes = drain_tail(&mut coordinator, &mut capture, Vec::new());
    let records: Vec<_> = passes
        .iter()
        .map(|(p, _)| {
            (
                p.reoffers,
                p.cleared,
                p.rearm_rows,
                p.images_done,
                p.rearm_started.clone(),
                p.units,
            )
        })
        .collect();
    assert_eq!(
        records,
        vec![
            (21, 1, 0, 0, vec![], 64),
            (21, 1, 0, 0, vec![FAT], 64),
            (7, 0, 2, 2, vec![empty_image(0)], 7 * 3 + 2 + 1),
            (0, 0, 0, 0, vec![], 0),
        ],
        "the clear's tail, then FAT's re-arm, then the empty image (one unit)"
    );
}

/// Past the pending cap a re-offer lands its refusal final,
/// counted, instead of queueing without bound.
#[test]
fn births_tail_reoffer_queue_is_capped() {
    let mut coordinator = tail_coordinator();
    let cap = crate::discovery::instances::MAX_PENDING;
    let offered: Vec<BirthReoffer> = (0..cap as u32 + 5)
        .map(|file| BirthReoffer {
            caller: None,
            image: OFFERED,
            file,
            reason: "joint_birth_registration_Capacity".to_string(),
            transient_pressure: true,
        })
        .collect();
    let pass = coordinator.run_births_tail(offered, None);
    assert_eq!(
        pass.reoffers_refused_full, 5,
        "five past the cap land final"
    );
    assert_eq!(pass.reoffers, STRIDE, "a shell lane lands one stride final");
    assert_eq!(pass.reoffers_waiting, cap - STRIDE);
    assert_eq!(
        coordinator.joint_birth_funnel().reoffer_exhausted,
        5 + STRIDE as u64,
        "every landed re-offer is counted"
    );
}

/// The fan-out gate with the retry table full at the caps: 1024
/// queued images, 4096 journal keys, 1024 observed files to re-arm
/// whose retries were consumed, and the 4096-row retry table full
/// of 3072 live retries ahead of 1024 never-observed ones. Every
/// re-arm arms at the cap; the per-pass corpse sweep examines at
/// most one stride of rows, so a pass stays within two strides of
/// router visits plus the peek row, and arms past the sweep's
/// budget fail closed, counted in the typed record.
#[test]
fn births_tail_with_the_retry_table_full_stays_within_two_strides() {
    use crate::semantics_objects::journal::joint_driver::RawQuantumIdentity as Q;
    let (mut coordinator, mut capture, _) = live_tail_scene(1024, 4096, 1024, 0);
    let router = capture.router_mut_for_test();
    for file in 0..1024 {
        router.note_routed_call(FAT, file, None);
    }
    for cookie in 3..6u64 {
        observe_files(
            &mut capture,
            ImageIdentity {
                task_cookie: cookie,
                exec_id: 1,
            },
            1024,
        );
    }
    let router = capture.router_mut_for_test();
    for file in 0..1024 {
        router.note_routed_call(
            ImageIdentity {
                task_cookie: 6,
                exec_id: 1,
            },
            file,
            Some(Q::scripted(u64::from(file))),
        );
    }
    assert_eq!(router.birth_retry_len_for_test(), 4096, "the table is full");
    let passes = drain_tail(&mut coordinator, &mut capture, Vec::new());
    for (index, (pass, [registry, instance, births, router])) in passes.iter().enumerate() {
        assert!(pass.units <= STRIDE, "pass {index}: {} units", pass.units);
        assert!(*births <= STRIDE, "pass {index}: {births} journal visits");
        assert!(
            *router <= 2 * STRIDE + 1,
            "pass {index}: {router} router visits (re-arm, peek, sweep)"
        );
        assert!(registry + instance <= 2 * STRIDE, "pass {index}");
    }
    let total = |f: fn(&TailPass) -> usize| passes.iter().map(|(p, _)| f(p)).sum::<usize>();
    assert_eq!(total(|p| p.rearm_rows), 1024, "every file walked once");
    assert_eq!(
        total(|p| p.rearmed),
        0,
        "the sweep's stride met only live retries: every arm failed closed, counted"
    );
    // Production disclosure: every unarmed arm reaches the funnel and
    // one deferred gap row whose repeats count them all.
    assert_eq!(
        passes.iter().map(|(p, _)| p.unarmed_disclosed).sum::<u64>(),
        1024,
        "every unarmed arm disclosed"
    );
    let funnel = coordinator.joint_birth_funnel();
    assert_eq!(
        (funnel.retry_unarmed_at_cap, funnel.rearm_unarmed),
        (1024, 1024),
        "the funnel counts each unarmed arm and the tail's shortfall"
    );
    assert_eq!(capture.router().counters().retry_unarmed_at_cap, 1024);
    coordinator.registry_mut().publish();
    let registry = coordinator.registry();
    let rows: Vec<u64> = registry
        .gaps()
        .iter()
        .zip(registry.gap_repeats())
        .filter(|(gap, _)| {
            gap.subject == crate::inventory_present::JOINT_BIRTH_DEFERRED_SUBJECT
                && gap.reason == crate::inventory_present::JOINT_BIRTH_RETRY_FULL_REASON
        })
        .map(|(_, repeats)| *repeats)
        .collect();
    assert_eq!(rows, vec![1024], "one named row counting all 1024");
    assert_eq!(total(|p| p.cleared), 4096);
    assert_eq!(total(|p| p.images_done), 1024);
    assert_eq!(
        capture.router().birth_retry_len_for_test(),
        4096,
        "no live retry was dropped to make room"
    );
}

/// A full retry table behind the fat image's 64 observed files (the
/// reviewer's probe shape): the fat files' first calls land, four
/// images fill the observations, and pending calls on a fifth fill
/// the retry table to its cap with live rows.
fn full_retry_scene() -> (Coordinator, SemanticCapture) {
    use crate::semantics_objects::journal::joint_driver::RawQuantumIdentity as Q;
    let (coordinator, mut capture, _) = live_tail_scene(1, 64, 64, 0);
    let router = capture.router_mut_for_test();
    for file in 0..64 {
        router.note_routed_call(FAT, file, None);
    }
    for cookie in 6..10u64 {
        observe_files(
            &mut capture,
            ImageIdentity {
                task_cookie: cookie,
                exec_id: 1,
            },
            1008,
        );
    }
    let router = capture.router_mut_for_test();
    for file in 0..64 {
        router.note_routed_call(
            ImageIdentity {
                task_cookie: 10,
                exec_id: 1,
            },
            file,
            Some(Q::scripted(u64::from(file))),
        );
    }
    assert_eq!(router.birth_retry_len_for_test(), 4096, "the table is full");
    (coordinator, capture)
}

/// The deferred unarmed-retry rows (their repeats), after a publish.
fn unarmed_rows(coordinator: &mut Coordinator) -> Vec<u64> {
    coordinator.registry_mut().publish();
    let registry = coordinator.registry();
    registry
        .gaps()
        .iter()
        .zip(registry.gap_repeats())
        .filter(|(gap, _)| {
            gap.subject == crate::inventory_present::JOINT_BIRTH_DEFERRED_SUBJECT
                && gap.reason == crate::inventory_present::JOINT_BIRTH_RETRY_FULL_REASON
        })
        .map(|(_, repeats)| *repeats)
        .collect()
}

/// A run that stops right after a Births pass spent its whole
/// stride re-arming at the full table: the pass discloses nothing
/// (no unit left), so the tally waits in the router, and the
/// terminal drain (what every stop disclosure and the final
/// dispatcher run through the lane) lands it as the counted row
/// with the exact count, once.
#[test]
fn terminal_drain_lands_a_spent_pass_unarmed_tally() {
    let (mut coordinator, mut capture) = full_retry_scene();
    let clear = coordinator.run_births_tail(Vec::new(), Some(&mut capture));
    assert_eq!((clear.units, clear.cleared, clear.rearm_rows), (64, 64, 0));
    let pass = coordinator.run_births_tail(Vec::new(), Some(&mut capture));
    assert_eq!(
        (
            pass.units,
            pass.rearm_rows,
            pass.rearmed,
            pass.unarmed_disclosed
        ),
        (64, 64, 0, 0),
        "the pass spent its stride re-arming and disclosed nothing"
    );
    assert_eq!(coordinator.joint_birth_funnel().retry_unarmed_at_cap, 0);
    assert_eq!(capture.router().counters().retry_unarmed_at_cap, 64);
    assert!(
        unarmed_rows(&mut coordinator).is_empty(),
        "nothing staged yet"
    );
    // The stop: the lane's drain takes the live router's tally.
    assert!(
        coordinator.record_retry_unarmed_at_cap(capture.take_retry_unarmed_at_cap()),
        "the terminal drain stages the row"
    );
    assert_eq!(coordinator.joint_birth_funnel().retry_unarmed_at_cap, 64);
    assert_eq!(unarmed_rows(&mut coordinator), vec![64], "the exact count");
    assert!(
        !coordinator.record_retry_unarmed_at_cap(capture.take_retry_unarmed_at_cap()),
        "a second drain finds nothing: no double count"
    );
    assert_eq!(coordinator.joint_birth_funnel().retry_unarmed_at_cap, 64);
}

/// Arm failures with no Births pass at all (sightings and routed
/// calls on the full table): the terminal drain alone lands them
/// as the counted row, equal to the router's exact refusal count.
#[test]
fn terminal_drain_lands_scan_only_unarmed_arms() {
    let (mut coordinator, mut capture) = full_retry_scene();
    observe_files(
        &mut capture,
        ImageIdentity {
            task_cookie: 11,
            exec_id: 1,
        },
        10,
    );
    let router = capture.router_mut_for_test();
    for file in 0..10 {
        router.note_routed_call(
            ImageIdentity {
                task_cookie: 12,
                exec_id: 1,
            },
            file,
            None,
        );
    }
    let refused = capture.router().counters().retry_unarmed_at_cap;
    assert!(refused > 0, "the full table refused arms");
    assert!(coordinator.record_retry_unarmed_at_cap(capture.take_retry_unarmed_at_cap()));
    assert_eq!(
        coordinator.joint_birth_funnel().retry_unarmed_at_cap,
        refused
    );
    assert_eq!(unarmed_rows(&mut coordinator), vec![refused]);
}

/// The reseed queue stays a queue: one image queued twice is two
/// work items, each cleared and re-armed in turn.
#[test]
fn births_tail_runs_a_twice_queued_image_twice() {
    let (mut coordinator, mut capture, _) = live_tail_scene(1, 3, 2, 0);
    coordinator.registry_mut().queue_joint_reseed_for_test(FAT);
    let passes = drain_tail(&mut coordinator, &mut capture, Vec::new());
    assert_eq!(passes.len(), 2, "one pass, then idle");
    let pass = &passes[0].0;
    assert_eq!(
        (pass.cleared, pass.rearm_rows, pass.images_done),
        (6, 4, 2),
        "both items cleared and re-armed"
    );
    assert_eq!(pass.rearm_started, vec![FAT, FAT]);
}

/// An image retired and replaced (same task, new exec) between
/// slices: the item finishes its clear, opens no re-arm for the
/// retired image, and never touches the replacement's retries.
#[test]
fn births_tail_skips_an_image_retired_between_slices() {
    use crate::semantics_objects::journal::joint_driver::RawQuantumIdentity as Q;
    let (mut coordinator, mut capture, _) = live_tail_scene(1, 100, 100, 0);
    let pass = coordinator.run_births_tail(Vec::new(), Some(&mut capture));
    assert_eq!(
        (pass.cleared, pass.rearm_rows, pass.images_done),
        (64, 0, 0)
    );
    let replacement = ImageIdentity {
        task_cookie: FAT.task_cookie,
        exec_id: FAT.exec_id + 1,
    };
    let router = capture.router_mut_for_test();
    let _ = router.retire_image(FAT);
    observe_files(&mut capture, replacement, 10);
    let router = capture.router_mut_for_test();
    for file in 0..10 {
        router.note_routed_call(replacement, file, Some(Q::scripted(u64::from(file))));
    }
    let passes = drain_tail(&mut coordinator, &mut capture, Vec::new());
    assert_eq!(passes.len(), 2, "one more pass, then idle");
    let pass = &passes[0].0;
    assert_eq!(
        (pass.cleared, pass.rearm_rows, pass.images_done),
        (36, 0, 1),
        "the clear finishes; the retired image re-arms nothing"
    );
    assert_eq!(
        pass.rearm_started,
        vec![FAT],
        "the re-arm attempt for the retired image opens nothing (no rows)"
    );
    for file in 0..10 {
        assert!(
            capture.router().birth_sighting_may_offer(replacement, file),
            "replacement file {file} keeps its call"
        );
    }
}

/// Observe `files` file slots of `image`, each mapped `partitions`
/// times at file offset zero (one router partition per mapping).
fn observe_wide_files(
    capture: &mut SemanticCapture,
    image: ImageIdentity,
    files: u32,
    partitions: u64,
) {
    use crate::attach::image_query::{CompleteEpochs, acquire_test_scan};
    use crate::discovery::instances::{MapRange, ObserveOutcome};
    let router = capture.router_mut_for_test();
    for file in 0..files {
        let base = 0x7f00_0000_0000 + (image.task_cookie << 32) + (u64::from(file) << 24);
        let ranges = (0..partitions)
            .map(|part| {
                let start = base + (part << 16);
                MapRange::new(start, start + 0x1000, 0, false)
            })
            .collect();
        let proof = acquire_test_scan(
            router.domain(),
            image,
            file,
            CompleteEpochs {
                local: 1,
                global: 0,
                fault: 0,
                sticky: 0,
                record_flags: 0,
            },
            ranges,
            router.fence(),
        )
        .expect("scan acquires");
        let (outcome, _) = router.observe(proof);
        assert!(matches!(outcome, ObserveOutcome::New), "file {file} mints");
    }
}

/// A re-offer is not one leaf: it walks the key's current
/// partitions (its routers) and evicts them. Keys mapped 16 times
/// each: every pass still spends at most one stride of units and
/// router visits, each re-offer costs one unit plus two per
/// partition (the naming walk and the eviction), and all run.
#[test]
fn births_tail_charges_each_reoffer_partition() {
    const PARTITIONS: u64 = 16;
    let mut coordinator = tail_coordinator();
    let mut capture =
        SemanticCapture::in_domain(NativeDomainId::mint(), TickLimits::default()).unwrap();
    observe_wide_files(&mut capture, OFFERED, 64, PARTITIONS);
    let offered = (0..64)
        .map(|file| BirthReoffer {
            caller: None,
            image: OFFERED,
            file,
            reason: "joint_birth_registration_Capacity".to_string(),
            transient_pressure: true,
        })
        .collect();
    let passes = drain_tail(&mut coordinator, &mut capture, offered);
    for (index, (pass, [registry, instance, births, router])) in passes.iter().enumerate() {
        assert!(pass.units <= STRIDE, "pass {index}: {} units", pass.units);
        assert!(
            *router <= STRIDE + 1,
            "pass {index}: {router} router visits for {} re-offers",
            pass.reoffers
        );
        assert!(*births <= STRIDE, "pass {index}: {births} journal visits");
        assert!(registry + instance <= 2 * STRIDE, "pass {index}");
    }
    let total = |f: fn(&TailPass) -> usize| passes.iter().map(|(p, _)| f(p)).sum::<usize>();
    assert_eq!(total(|p| p.reoffers), 64, "every re-offer ran");
    assert_eq!(
        total(|p| p.units),
        64 * (1 + 2 * PARTITIONS as usize),
        "one unit per re-offer plus two per partition"
    );
    assert_eq!(coordinator.joint_birth_funnel().reoffer_armed, 64);
}

/// A re-offer whose partition walks could never fit a pass lands
/// final, counted and named, at one unit and no router walk; one
/// just inside the limit runs whole on the next pass.
#[test]
fn births_tail_lands_an_oversized_reoffer_final() {
    let mut coordinator = tail_coordinator();
    let mut capture =
        SemanticCapture::in_domain(NativeDomainId::mint(), TickLimits::default()).unwrap();
    // 31 partitions cost 63 units, past the 62-unit limit; 30 cost 61.
    let wide = ImageIdentity {
        task_cookie: 7,
        exec_id: 1,
    };
    observe_wide_files(&mut capture, wide, 1, 31);
    observe_wide_files(&mut capture, OFFERED, 1, 30);
    let offered = [wide, OFFERED]
        .into_iter()
        .map(|image| BirthReoffer {
            caller: None,
            image,
            file: 0,
            reason: "joint_birth_registration_Capacity".to_string(),
            transient_pressure: true,
        })
        .collect();
    let passes = drain_tail(&mut coordinator, &mut capture, offered);
    let records: Vec<_> = passes
        .iter()
        .map(|(p, [_, _, _, router])| (p.reoffers_refused_oversized, p.reoffers, p.units, *router))
        .collect();
    assert_eq!(
        records,
        vec![(1, 1, 1 + 61, 60), (0, 0, 0, 0)],
        "the oversized one lands at one unit, the other runs whole"
    );
    assert_eq!(coordinator.joint_birth_funnel().reoffer_oversized, 1);
    assert_eq!(coordinator.joint_birth_funnel().reoffer_armed, 1);
    assert!(
        coordinator
            .registry()
            .staged_scope_gaps_for_test()
            .iter()
            .any(|(_, reason)| reason == "joint_birth_registration_Capacity reoffer_oversized"),
        "the refusal is named"
    );
}
