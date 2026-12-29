//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry/tests.rs

use super::*;

/// Each staged row's folded entries accumulate per scope (the
/// owning module, and run-wide): the image's call lower bound
/// grows with every row, saturating, never reset.
#[test]
pub(super) fn unbound_images_accumulate_folded_calls_per_scope() {
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[
            ("/lib/a.so", 11, AdmissionState::Admitted),
            ("/lib/b.so", 12, AdmissionState::Admitted),
        ],
    );
    let domain = NativeDomainId::mint();
    let cookie = DomainCookie::scripted(domain, 41);
    let provisional = unbound_exe(0, 0, None, ExeResolution::NoExecRecord);
    for (modules, first_ns, entries) in [
        (vec![keys[0].clone()], 210, 2),
        (vec![keys[0].clone()], 220, 3),
        (vec![keys[1].clone()], 230, 7),
    ] {
        registry.note_unbound_witness_with_image(
            modules,
            first_ns,
            UnboundReason::NoLiveCaller,
            entries,
            Some(unbound_image(
                cookie,
                9,
                first_ns,
                entries,
                provisional.clone(),
            )),
        );
        registry.publish();
    }
    let a = module_pids(&registry, &keys[0]);
    assert_eq!(a.len(), 1);
    assert_eq!((a[0].calls_at_least, a[0].first_call_ns), (5, 210));
    let b = module_pids(&registry, &keys[1]);
    assert_eq!(b.len(), 1);
    assert_eq!((b[0].calls_at_least, b[0].first_call_ns), (7, 230));
    let wide = registry.unidentified_pids();
    assert_eq!(wide.len(), 1);
    assert_eq!((wide[0].calls_at_least, wide[0].first_call_ns), (12, 210));
}

/// A staged image carries its resolved executable into every
/// image set that holds it.
#[test]
pub(super) fn unbound_images_carry_their_resolved_executable() {
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[("/lib/a.so", 11, AdmissionState::Admitted)],
    );
    let cookie = DomainCookie::scripted(NativeDomainId::mint(), 41);
    let exe = unbound_exe(8, 99, Some("/bin/x"), ExeResolution::ProcAlive);
    registry.note_unbound_witness_with_image(
        vec![keys[0].clone()],
        210,
        UnboundReason::NoLiveCaller,
        2,
        Some(unbound_image(cookie, 9, 210, 2, exe.clone())),
    );
    registry.publish();
    assert_eq!(module_pids(&registry, &keys[0])[0].exe, exe);
    assert_eq!(registry.unidentified_pids()[0].exe, exe);
}

/// Churn bound (v080-rss-churn-bound twin G1): one image per churn
/// fork must not grow the run-wide retained set without bound:
/// past the retention bound the oldest images fold into exact
/// aggregates, so the retained sample stays bounded while the
/// published total stays exact.
#[test]
pub(super) fn run_wide_unbound_retention_stays_bounded_under_churn() {
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[("/lib/a.so", 11, AdmissionState::Admitted)],
    );
    let domain = NativeDomainId::mint();
    let provisional = unbound_exe(0, 0, None, ExeResolution::NoExecRecord);
    let resolved = unbound_exe(8, 99, Some("/bin/x"), ExeResolution::SystemIndex);
    const IMAGES: u64 = 1200;
    for index in 0..IMAGES {
        let cookie = DomainCookie::scripted(domain, 41 + index);
        let exe = if index % 2 == 0 {
            provisional.clone()
        } else {
            resolved.clone()
        };
        registry.note_unbound_witness_with_image(
            vec![keys[0].clone()],
            1000 + index,
            UnboundReason::NoLiveCaller,
            2,
            Some(unbound_image(
                cookie,
                1000 + index as u32,
                1000 + index,
                2,
                exe,
            )),
        );
        if index % 100 == 99 {
            registry.publish();
        }
    }
    registry.publish();
    assert_eq!(
        registry.unidentified_images(),
        IMAGES,
        "every churn image counts exactly once"
    );
    assert!(
        registry.unidentified_pids().len() <= 512,
        "the retained run-wide sample stays bounded: {}",
        registry.unidentified_pids().len()
    );
    assert!(
        !registry.unidentified_images_saturated(),
        "folding is retention, never saturation"
    );
}

/// The fold runs at the apply choke point, not just on the plain
/// publish path: staged rows applied directly (as the joint path
/// does) fold past the retention bound with exact totals.
#[test]
pub(super) fn unbound_fold_runs_on_every_apply_path() {
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[("/lib/a.so", 11, AdmissionState::Admitted)],
    );
    let domain = NativeDomainId::mint();
    let provisional = unbound_exe(0, 0, None, ExeResolution::NoExecRecord);
    for index in 0..600u64 {
        let cookie = DomainCookie::scripted(domain, 41 + index);
        registry.note_unbound_witness_with_image(
            vec![keys[0].clone()],
            1000 + index,
            UnboundReason::NoLiveCaller,
            2,
            Some(unbound_image(
                cookie,
                1000 + index as u32,
                1000 + index,
                2,
                provisional.clone(),
            )),
        );
    }
    let applied = registry.apply_staged(None, None);
    assert_eq!(applied, 600, "every staged row applies");
    assert_eq!(registry.unidentified_images(), 600);
    assert_eq!(
        registry.unidentified_pids().len(),
        512,
        "the direct apply folds past the retention bound"
    );
}

/// A registry with `images` staged unbound images across
/// publishes (100 per publish), alternating provisional and
/// resolved exes, plus their domain for cookie reconstruction.
pub(super) fn churned_registry(images: u64) -> (CallerRegistry, NativeDomainId) {
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[("/lib/a.so", 11, AdmissionState::Admitted)],
    );
    let domain = NativeDomainId::mint();
    let provisional = unbound_exe(0, 0, None, ExeResolution::NoExecRecord);
    let resolved = unbound_exe(8, 99, Some("/bin/x"), ExeResolution::SystemIndex);
    for index in 0..images {
        let cookie = DomainCookie::scripted(domain, 41 + index);
        let exe = if index % 2 == 0 {
            provisional.clone()
        } else {
            resolved.clone()
        };
        registry.note_unbound_witness_with_image(
            vec![keys[0].clone()],
            1000 + index,
            UnboundReason::NoLiveCaller,
            2,
            Some(unbound_image(
                cookie,
                1000 + index as u32,
                1000 + index,
                2,
                exe,
            )),
        );
        if index % 100 == 99 {
            registry.publish();
        }
    }
    registry.publish();
    (registry, domain)
}

/// Folded exe groups reconcile exactly: every churn image lands
/// in exactly one group with its calls, the samples keep the
/// oldest pids per group, and the retained set plus the groups
/// sum to the published total.
#[test]
pub(super) fn folded_exe_groups_reconcile_to_the_exact_total() {
    let (registry, _) = churned_registry(1200);
    assert_eq!(registry.unidentified_images(), 1200);
    assert_eq!(registry.unidentified_pids().len(), 512);
    let summary = registry.unidentified_exe_summary();
    assert_eq!(summary.groups.len(), 2, "one group per exe");
    assert_eq!((summary.overflow_images, summary.overflow_calls), (0, 0));
    let mut totals = (0u64, 0u64);
    for group in &summary.groups {
        totals.0 = totals.0.saturating_add(group.images);
        totals.1 = totals.1.saturating_add(group.calls);
        let pids: Vec<u32> = group.sample.iter().map(|pid| pid.pid_host).collect();
        match &group.key {
            UnboundExeGroupKey::Unknown(ExeResolution::NoExecRecord, id) if id.is_absent() => {
                assert_eq!((group.images, group.calls), (600, 1200));
                assert_eq!(pids, vec![1000, 1002, 1004, 1006, 1008]);
            }
            UnboundExeGroupKey::Path(path) => {
                assert_eq!(path, "/bin/x");
                assert_eq!((group.images, group.calls), (600, 1200));
                assert_eq!(pids, vec![1001, 1003, 1005, 1007, 1009]);
            }
            key => panic!("unexpected group key: {key:?}"),
        }
    }
    assert_eq!(
        totals,
        (1200, 2400),
        "groups count every image and call once"
    );
    assert_eq!(
        registry.memory_lens().unbound_folded.len,
        2,
        "the lens counts the folded buckets"
    );
}

/// Past the group bound further groups fold into the counted
/// overflow: groups stay bounded while groups plus overflow
/// reconcile to the exact total.
#[test]
pub(super) fn fold_group_overflow_counts_past_the_group_bound() {
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[("/lib/a.so", 11, AdmissionState::Admitted)],
    );
    let domain = NativeDomainId::mint();
    for index in 0..1700u64 {
        let cookie = DomainCookie::scripted(domain, 41 + index);
        let path = format!("/bin/x{index}");
        let exe = unbound_exe(8, 99 + index, Some(&path), ExeResolution::SystemIndex);
        registry.note_unbound_witness_with_image(
            vec![keys[0].clone()],
            1000 + index,
            UnboundReason::NoLiveCaller,
            2,
            Some(unbound_image(
                cookie,
                1000 + index as u32,
                1000 + index,
                2,
                exe,
            )),
        );
        if index % 100 == 99 {
            registry.publish();
        }
    }
    registry.publish();
    assert_eq!(registry.unidentified_images(), 1700);
    let summary = registry.unidentified_exe_summary();
    assert_eq!(summary.groups.len(), UNBOUND_FOLD_GROUPS_MAX);
    let grouped: u64 = summary
        .groups
        .iter()
        .map(|group| group.images)
        .sum::<u64>()
        .saturating_add(summary.overflow_images);
    assert_eq!(grouped, 1700, "groups plus overflow count every image once");
    assert!(
        summary.overflow_images > 0,
        "distinct exes past the bound overflow instead of naming rows"
    );
}

/// The summary carries the global oldest pids past the group
/// bound (R2 twin F2b): the oldest pid sits in the quietest
/// group, which the busiest-first drain drops — but the
/// pre-drain carrier still names it.
#[test]
pub(super) fn unidentified_summary_carries_global_oldest_pids_past_the_group_bound() {
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[("/lib/a.so", 11, AdmissionState::Admitted)],
    );
    let domain = NativeDomainId::mint();
    for index in 0..1025u64 {
        let cookie = DomainCookie::scripted(domain, 41 + index);
        let path = format!("/bin/x{index}");
        let exe = unbound_exe(8, 99 + index, Some(&path), ExeResolution::SystemIndex);
        // The oldest image calls least, so its group drains.
        let calls = if index == 0 { 1 } else { 2 };
        registry.note_unbound_witness_with_image(
            vec![keys[0].clone()],
            1000 + index,
            UnboundReason::NoLiveCaller,
            calls,
            Some(unbound_image(
                cookie,
                1000 + index as u32,
                1000 + index,
                calls,
                exe,
            )),
        );
        if index % 100 == 99 {
            registry.publish();
        }
    }
    registry.publish();
    assert_eq!(registry.unidentified_images(), 1025);
    let summary = registry.unidentified_exe_summary();
    assert_eq!(summary.groups.len(), UNBOUND_FOLD_GROUPS_MAX);
    assert!(
        summary.overflow_images > 0,
        "the quietest group drains past the bound"
    );
    let kept: Vec<u32> = summary
        .groups
        .iter()
        .flat_map(|group| group.sample.iter().map(|pid| pid.pid_host))
        .collect();
    assert!(
        !kept.contains(&1000),
        "the oldest pid drains with its quiet group"
    );
    let oldest: Vec<u32> = summary.oldest.iter().map(|pid| pid.pid_host).collect();
    assert_eq!(
        oldest,
        vec![1000, 1001, 1002, 1003, 1004],
        "the carrier names the global oldest pids"
    );
}

/// The loss flip moves folded buckets too: the domain's
/// still-unjoined folded images read `exec_record_lost` with
/// exact totals, joined buckets keep their verdicts, and a
/// second flip changes nothing.
#[test]
pub(super) fn exec_loss_flip_moves_folded_buckets_to_lost() {
    let (mut registry, domain) = churned_registry(600);
    registry.flip_unbound_exec_loss(domain);
    let summary = registry.unidentified_exe_summary();
    assert_eq!(summary.groups.len(), 2);
    for group in &summary.groups {
        match &group.key {
            UnboundExeGroupKey::Unknown(ExeResolution::ExecRecordLost, id) if id.is_absent() => {
                assert_eq!((group.images, group.calls), (300, 600));
            }
            UnboundExeGroupKey::Path(path) => {
                assert_eq!(path, "/bin/x");
                assert_eq!((group.images, group.calls), (300, 600));
            }
            key => panic!("unexpected group key: {key:?}"),
        }
    }
    registry.flip_unbound_exec_loss(domain);
    let again = registry.unidentified_exe_summary();
    assert_eq!(again.groups.len(), 2, "a second flip changes nothing");
    assert_eq!(registry.unidentified_images(), 600);
}

/// A backfill past the retention window keeps the honest unknown:
/// the folded image is out of the backfill index (like a
/// saturation-dropped one), so the late EXEC attaches nowhere —
/// totals stay exact and the group keeps its provisional key.
#[test]
pub(super) fn late_backfill_past_the_retention_window_keeps_the_honest_unknown() {
    let (mut registry, domain) = churned_registry(600);
    let folded = DomainCookie::scripted(domain, 41);
    assert!(
        !registry.has_unbound_image(folded),
        "the oldest image left the retained backfill index"
    );
    let exe = unbound_exe(8, 99, Some("/bin/x"), ExeResolution::SystemIndex);
    registry.attach_unbound_exe(folded, 0, exe);
    assert_eq!(registry.unidentified_images(), 600);
    let summary = registry.unidentified_exe_summary();
    let provisional = summary
        .groups
        .iter()
        .find(|group| {
            matches!(
                group.key,
                UnboundExeGroupKey::Unknown(ExeResolution::NoExecRecord, id) if id.is_absent()
            )
        })
        .expect("the provisional group keeps its key");
    assert_eq!(provisional.images, 300);
}

/// Resolve-once: a refresh row never replaces the stored
/// executable (only the EXEC backfill and the loss flip update
/// it); calls still accumulate and the first call stays minimal.
#[test]
pub(super) fn unbound_image_refresh_keeps_the_first_executable() {
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[("/lib/a.so", 11, AdmissionState::Admitted)],
    );
    let cookie = DomainCookie::scripted(NativeDomainId::mint(), 41);
    let first = unbound_exe(8, 99, Some("/bin/x"), ExeResolution::ProcAlive);
    let later = unbound_exe(8, 1000, Some("/bin/y"), ExeResolution::SystemIndex);
    registry.note_unbound_witness_with_image(
        vec![keys[0].clone()],
        210,
        UnboundReason::NoLiveCaller,
        2,
        Some(unbound_image(cookie, 9, 210, 2, first.clone())),
    );
    registry.note_unbound_witness_with_image(
        vec![keys[0].clone()],
        220,
        UnboundReason::NoLiveCaller,
        3,
        Some(unbound_image(cookie, 9, 220, 3, later)),
    );
    registry.publish();
    let pids = module_pids(&registry, &keys[0]);
    assert_eq!(pids.len(), 1);
    assert_eq!(pids[0].exe, first);
    assert_eq!((pids[0].calls_at_least, pids[0].first_call_ns), (5, 210));
}

/// Re-witnessed folded cookie (v080-rss-churn-bound R2 twin F1): a
/// cookie that folded out of the retained set and is staged again
/// (a never-bound image touching a second object in a later pass)
/// is a refresh, not a new image: the published total counts it
/// once with summed calls, and its pid appears once in the
/// summary.
#[test]
pub(super) fn rewitnessed_folded_cookie_counts_once_with_summed_calls() {
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[("/lib/a.so", 11, AdmissionState::Admitted)],
    );
    let domain = NativeDomainId::mint();
    let cookie = DomainCookie::scripted(domain, 41);
    let provisional = unbound_exe(0, 0, None, ExeResolution::NoExecRecord);
    registry.note_unbound_witness_with_image(
        vec![keys[0].clone()],
        1000,
        UnboundReason::NoLiveCaller,
        2,
        Some(unbound_image(cookie, 9, 1000, 2, provisional.clone())),
    );
    registry.publish();
    for index in 0..600u64 {
        let newer = DomainCookie::scripted(domain, 42 + index);
        registry.note_unbound_witness_with_image(
            vec![keys[0].clone()],
            1001 + index,
            UnboundReason::NoLiveCaller,
            2,
            Some(unbound_image(
                newer,
                1000 + index as u32,
                1001 + index,
                2,
                provisional.clone(),
            )),
        );
        if index % 100 == 99 {
            registry.publish();
        }
    }
    registry.publish();
    assert_eq!(registry.unidentified_images(), 601);
    assert!(
        !registry.has_unbound_image(cookie),
        "C folded out of the retained set before the re-witness"
    );
    // A later pass re-stages C (second object, later row): a
    // refresh of the folded image, not a brand-new image.
    registry.note_unbound_witness_with_image(
        vec![keys[0].clone()],
        2000,
        UnboundReason::NoLiveCaller,
        3,
        Some(unbound_image(cookie, 9, 2000, 3, provisional.clone())),
    );
    registry.publish();
    assert_eq!(
        registry.unidentified_images(),
        601,
        "the re-witnessed folded cookie counts once"
    );
    assert!(
        !registry.unidentified_images_saturated(),
        "a refresh is never saturation"
    );
    let summary = registry.unidentified_exe_summary();
    assert_eq!(summary.groups.len(), 1, "one provisional group");
    assert_eq!(
        (summary.groups[0].images, summary.groups[0].calls),
        (601, 1205),
        "601 images with C's calls summed (2 + 3)"
    );
    let dups = summary.groups[0]
        .sample
        .iter()
        .filter(|pid| pid.pid_host == 9)
        .count();
    assert_eq!(dups, 1, "the re-witnessed pid appears once in the sample");
}

/// Re-witness past the folded-cookie window (R2 twin F1b): a
/// cookie folded so long ago that the bounded ring forgot it
/// still never counts as a new image. Its refresh calls join the
/// counted overflow (images unchanged), so every total stays
/// exact without a false saturation flag.
#[test]
pub(super) fn rewitnessed_long_folded_cookie_counts_calls_without_a_new_image() {
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[("/lib/a.so", 11, AdmissionState::Admitted)],
    );
    let domain = NativeDomainId::mint();
    let cookie = DomainCookie::scripted(domain, 41);
    let provisional = unbound_exe(0, 0, None, ExeResolution::NoExecRecord);
    registry.note_unbound_witness_with_image(
        vec![keys[0].clone()],
        1000,
        UnboundReason::NoLiveCaller,
        2,
        Some(unbound_image(cookie, 9, 1000, 2, provisional.clone())),
    );
    registry.publish();
    const NEWER: u64 = 4700;
    for index in 0..NEWER {
        let newer = DomainCookie::scripted(domain, 42 + index);
        registry.note_unbound_witness_with_image(
            vec![keys[0].clone()],
            1001 + index,
            UnboundReason::NoLiveCaller,
            2,
            Some(unbound_image(
                newer,
                1000 + index as u32,
                1001 + index,
                2,
                provisional.clone(),
            )),
        );
        if index % 100 == 99 {
            registry.publish();
        }
    }
    registry.publish();
    assert_eq!(registry.unidentified_images(), NEWER + 1);
    assert_eq!(
        registry.fold_ring_len_for_test(),
        4096,
        "the ring evicts past its bound, so C is long forgotten"
    );
    // A later pass re-stages the long-folded cookie.
    registry.note_unbound_witness_with_image(
        vec![keys[0].clone()],
        9000,
        UnboundReason::NoLiveCaller,
        3,
        Some(unbound_image(cookie, 9, 9000, 3, provisional.clone())),
    );
    registry.publish();
    assert_eq!(
        registry.unidentified_images(),
        NEWER + 1,
        "the long-folded re-witness counts no new image"
    );
    assert!(
        !registry.unidentified_images_saturated(),
        "a refresh is never saturation"
    );
    let summary = registry.unidentified_exe_summary();
    let grouped: u64 = summary.groups.iter().map(|group| group.images).sum();
    assert_eq!(
        grouped.saturating_add(summary.overflow_images),
        NEWER + 1,
        "groups plus overflow count every image once"
    );
    let calls: u64 = summary
        .groups
        .iter()
        .map(|group| group.calls)
        .sum::<u64>()
        .saturating_add(summary.overflow_calls);
    assert_eq!(
        calls,
        (NEWER + 1) * 2 + 3,
        "the refresh calls stay counted exactly"
    );
}

/// Programs that are known after all: what was told of them leaves the library
/// and the whole run, also what was folded there, and nothing else does.
#[test]
pub(super) fn programs_that_become_known_take_their_calls_with_them() {
    const PROGRAMS: u64 = 600;
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[("/lib/a.so", 11, AdmissionState::Admitted)],
    );
    let domain = NativeDomainId::mint();
    let exe = unbound_exe(8, 99, Some("/bin/x"), ExeResolution::SystemIndex);
    let reason = UnboundReason::NoLiveCaller;
    let cookie = |index| DomainCookie::scripted(domain, 41 + index);
    for index in 0..PROGRAMS {
        let at = 1_000 + index;
        let image = unbound_image(cookie(index), 1_000 + index as u32, at, 2, exe.clone());
        registry.note_unbound_witness_with_image(vec![keys[0].clone()], at, reason, 2, Some(image));
    }
    registry.publish();
    let told = |registry: &CallerRegistry| {
        let summary = registry.unidentified_exe_summary();
        let calls: u64 = summary.groups.iter().map(|group| group.calls).sum();
        let entries = (registry.modules())
            .filter_map(|module| module.unbound_use.as_ref())
            .map(|unbound| unbound.entries)
            .sum::<u64>();
        let rows = unbound_rows(registry);
        (registry.unidentified_images(), calls, entries, rows)
    };
    assert_eq!(told(&registry), (600, 1_200, 1_200, 600));
    // The oldest ones are folded, the last one is not.
    for index in [0, 1, PROGRAMS - 1] {
        registry.take_back_unidentified_use(keys[0].clone(), cookie(index), reason, 2);
    }
    registry.publish();
    assert_eq!(told(&registry), (597, 1_194, 1_194, 597));
    let class_of_gap = |registry: &CallerRegistry| {
        let of = |gap: &RegistryGap| gap.subject == UNBOUND_USE_SUBJECT;
        let at = registry.gaps().iter().position(of).expect("the gap");
        registry.gap_classes()[at]
    };
    assert_eq!(class_of_gap(&registry), GapClass::Loss);
    for index in 2..PROGRAMS - 1 {
        registry.take_back_unidentified_use(keys[0].clone(), cookie(index), reason, 2);
    }
    registry.publish();
    assert_eq!(told(&registry), (0, 0, 0, 0));
    assert_eq!(class_of_gap(&registry), GapClass::Cleared);
}
