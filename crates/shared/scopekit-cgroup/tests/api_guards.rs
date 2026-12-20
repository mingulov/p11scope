//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Structural guards: corpus shape, pinned constants, refusal vocabularies,
//! and direct unit pins for the public control/budget seam.
//!
//! The differential tests prove parity with the recorded oracle; these guards
//! prove the corpora and the crate's constants are what the parity claim
//! assumes (no silent vector loss, no drifted bound, no path-carrying
//! refusal), and pin the `CollectionControl`/`charge_work` semantics at
//! their own seam without touching the filesystem.

use scopekit_cgroup::acquire::{
    MAX_OPEN_MEMBERSHIP_HANDLES, MEMBERSHIP_MAX_BYTES, MEMBERSHIP_PROBE_BYTES,
    MEMBERSHIP_READS_PER_SAMPLE, SAMPLE_SCRATCH_HEAP_BYTES, SAMPLE_SCRATCH_STACK_BYTES,
    SampleRefusal,
};
use scopekit_cgroup::membership::{
    MAX_CGROUP_BYTES, MAX_CGROUP_ROWS, MAX_COMPONENT_BYTES, MAX_PATH_COMPONENTS, ParseReason,
    ParseStatus,
};
use scopekit_cgroup::walk::{
    CandidateQuota, CgroupIncomplete, CgroupWalkBudget, CgroupWalkLimits, CollectionControl,
    CollectionOutcome, CollectionStop,
};
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Corpus shape: every vector well-formed, unique, and counted.
// ---------------------------------------------------------------------------

fn corpus_cases(text: &str, area: char) -> Vec<(String, String, String)> {
    let mut cases = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (input, recorded) = line
            .split_once(" => ")
            .unwrap_or_else(|| panic!("area {area}: line without ' => ': {line:?}"));
        assert!(
            !recorded.trim().is_empty() && recorded != "??",
            "area {area}: unfilled outcome"
        );
        let mut tokens = input.split_ascii_whitespace();
        assert_eq!(
            tokens.next(),
            Some(area.to_string().as_str()),
            "area letter"
        );
        let case = tokens.next().expect("case name").to_owned();
        for token in tokens {
            assert!(
                token.contains('='),
                "area {area} [{case}]: bad token {token:?}"
            );
        }
        cases.push((case, input.to_owned(), recorded.to_owned()));
    }
    cases
}

fn assert_unique(cases: &[(String, String, String)], area: char) {
    let mut seen = std::collections::BTreeSet::new();
    for (case, _, _) in cases {
        assert!(
            seen.insert(case.clone()),
            "area {area}: duplicate case {case}"
        );
    }
}

#[test]
fn corpora_are_well_formed_unique_and_counted() {
    let membership = corpus_cases(include_str!("corpus/membership.txt"), 'm');
    assert_unique(&membership, 'm');
    assert_eq!(membership.len(), 59, "membership vector count");
    for (case, _, recorded) in &membership {
        let status = recorded.split_ascii_whitespace().next().unwrap_or("");
        assert!(
            ["st=Recognized", "st=Unrecognized", "st=Refused"].contains(&status),
            "membership [{case}]: bad status"
        );
        assert!(recorded.contains("ilen=") && recorded.contains("isha="));
    }

    let acquire = corpus_cases(include_str!("corpus/acquire.txt"), 'a');
    assert_unique(&acquire, 'a');
    assert_eq!(acquire.len(), 28, "acquire vector count");
    for (case, _, recorded) in &acquire {
        assert!(
            recorded.starts_with("ok ") || recorded.starts_with("err="),
            "acquire [{case}]: bad outcome"
        );
        assert!(recorded.contains("opens=") && recorded.contains("peak="));
    }

    let retained = corpus_cases(include_str!("corpus/retained.txt"), 'r');
    assert_unique(&retained, 'r');
    assert_eq!(retained.len(), 14, "retained vector count");

    let walk = corpus_cases(include_str!("corpus/walk_trees.txt"), 't');
    assert_unique(&walk, 't');
    assert_eq!(walk.len(), 62, "walk vector count");
    for (case, _, recorded) in &walk {
        for token in ["p=", "u=", "un=", "treesh=", "files="] {
            assert!(recorded.contains(token), "walk [{case}]: missing {token}");
        }
    }
}

// ---------------------------------------------------------------------------
// Pinned constants: the bounds the parity claim assumes.
// ---------------------------------------------------------------------------

#[test]
fn membership_bounds_are_pinned() {
    assert_eq!(MAX_CGROUP_BYTES, 16 * 1024);
    assert_eq!(MAX_CGROUP_ROWS, 32);
    assert_eq!(MAX_PATH_COMPONENTS, 64);
    assert_eq!(MAX_COMPONENT_BYTES, 255);
    assert_eq!(MEMBERSHIP_MAX_BYTES, MAX_CGROUP_BYTES);
    assert_eq!(MEMBERSHIP_PROBE_BYTES, MAX_CGROUP_BYTES + 1);
    assert_eq!(MEMBERSHIP_READS_PER_SAMPLE, 2);
    assert_eq!(SAMPLE_SCRATCH_HEAP_BYTES, 2 * (MAX_CGROUP_BYTES + 1));
    assert_eq!(SAMPLE_SCRATCH_STACK_BYTES, 2 * size_of::<usize>());
    assert_eq!(MAX_OPEN_MEMBERSHIP_HANDLES, 1);
}

#[test]
fn walk_policy_defaults_are_pinned() {
    let limits = CgroupWalkLimits::default();
    assert_eq!(limits.directories, 4096);
    assert_eq!(limits.depth, 64);
    assert_eq!(limits.members, 65536);
    assert_eq!(limits.file_bytes, 1 << 20);
    assert_eq!(limits.total_bytes, 8 << 20);
    assert_eq!(limits.path_bytes, 1 << 20);
    assert_eq!(limits.work_units, 1 << 20);
    assert_eq!(limits.open_fds, 70);
    let quota = CandidateQuota::default();
    assert_eq!(quota.candidates, 256);
    assert_eq!(quota.work_units, 1 << 16);
}

// ---------------------------------------------------------------------------
// Refusal vocabularies: finite, exact, and path-free.
// ---------------------------------------------------------------------------

#[test]
fn refusal_debug_forms_are_exact_and_path_free() {
    let incompletes = [
        CgroupIncomplete::DirectoryLimit,
        CgroupIncomplete::DepthLimit,
        CgroupIncomplete::MemberLimit,
        CgroupIncomplete::FileBytesLimit,
        CgroupIncomplete::TotalBytesLimit,
        CgroupIncomplete::PathBytesLimit,
        CgroupIncomplete::WorkLimit,
        CgroupIncomplete::FdLimit,
        CgroupIncomplete::MalformedMembership,
        CgroupIncomplete::UnreadableMembership,
        CgroupIncomplete::UnreadableDirectory,
        CgroupIncomplete::ReplacedDirectory,
        CgroupIncomplete::UnsupportedMembership,
        CgroupIncomplete::ChangedMembership,
        CgroupIncomplete::Continuation,
        CgroupIncomplete::DiscoverySlice,
    ];
    assert_eq!(incompletes.len(), 16, "every CgroupIncomplete variant");
    for reason in incompletes {
        let debug = format!("{reason:?}");
        assert!(!debug.contains('/') && !debug.chars().any(|c| c.is_ascii_digit()));
    }
    let refusals = [
        SampleRefusal::Cancelled,
        SampleRefusal::DeadlineExceeded,
        SampleRefusal::OriginalExited,
        SampleRefusal::OriginalUnknown,
        SampleRefusal::MembershipOpenFailed,
        SampleRefusal::MembershipReadFailed,
        SampleRefusal::MembershipOversized,
        SampleRefusal::ChangedDuringSample,
    ];
    assert_eq!(refusals.len(), 8, "every SampleRefusal variant");
    for refusal in refusals {
        let debug = format!("{refusal:?}");
        assert!(!debug.contains('/') && !debug.chars().any(|c| c.is_ascii_digit()));
    }
    assert_eq!(
        format!("{:?}", CollectionStop::OperatorStop),
        "OperatorStop"
    );
    assert_eq!(format!("{:?}", CollectionStop::Deadline), "Deadline");
    assert_eq!(format!("{:?}", ParseStatus::Recognized), "Recognized");
    assert_eq!(format!("{:?}", ParseStatus::Unrecognized), "Unrecognized");
    assert_eq!(format!("{:?}", ParseStatus::Refused), "Refused");
    let reasons = [
        ParseReason::ByteLimit,
        ParseReason::RowLimit,
        ParseReason::ComponentLimit,
        ParseReason::ComponentTooLong,
        ParseReason::Malformed,
        ParseReason::MalformedEscape,
        ParseReason::HierarchyUnsupported,
        ParseReason::MembershipAmbiguous,
        ParseReason::Unrecognized,
        ParseReason::AmbiguousPattern,
    ];
    assert_eq!(reasons.len(), 10, "every ParseReason variant");
    for reason in reasons {
        let debug = format!("{reason:?}");
        assert!(!debug.contains('/') && !debug.chars().any(|c| c.is_ascii_digit()));
    }
}

// ---------------------------------------------------------------------------
// Control semantics at their own seam (no filesystem).
// ---------------------------------------------------------------------------

#[test]
fn control_cancel_and_deadline_latch_with_first_stop_sticky() {
    let control = CollectionControl::new(None);
    assert_eq!(control.check(), Ok(()));
    control.clone().cancel();
    assert_eq!(control.check(), Err(CollectionStop::OperatorStop));

    let expired = CollectionControl::new(Some(Instant::now() - Duration::from_secs(1)));
    assert_eq!(expired.check(), Err(CollectionStop::Deadline));
    // A latched deadline stays latched; a later cancel cannot overwrite it.
    expired.cancel();
    assert_eq!(expired.check(), Err(CollectionStop::Deadline));

    let fresh = CollectionControl::new(Some(Instant::now() + Duration::from_secs(30)));
    assert_eq!(fresh.check(), Ok(()));
}

#[test]
fn control_operator_source_latches_and_fork_drops_only_the_deadline() {
    let source = Arc::new(AtomicUsize::new(0));
    let run = CollectionControl::new(Some(Instant::now() - Duration::from_secs(1)))
        .with_operator_stop_source(Arc::clone(&source));
    let worker = run.without_deadline();
    assert_eq!(run.check(), Err(CollectionStop::Deadline));
    assert_eq!(worker.check(), Ok(()), "forked worker carries no deadline");
    run.cancel();
    assert_eq!(worker.check(), Ok(()), "run latch does not reach the fork");
    source.store(1, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(worker.check(), Err(CollectionStop::OperatorStop));
}

#[test]
fn control_deadline_fires_at_exact_equality() {
    // The gate is `now >= deadline`: a clock reading exactly the deadline
    // refuses. Pinned with an injected clock (wall time cannot hit this).
    let tick = Instant::now();
    let control = CollectionControl::with_clock(Some(tick), move || tick);
    assert_eq!(control.check(), Err(CollectionStop::Deadline));
    let before = CollectionControl::with_clock(Some(tick), move || tick - Duration::from_nanos(1));
    assert_eq!(before.check(), Ok(()));
}

#[test]
fn control_worker_returned_flag_is_set_once() {
    let control = CollectionControl::new(None);
    assert!(!control.worker_returned());
    control.mark_worker_returned();
    assert!(control.worker_returned());
}

// ---------------------------------------------------------------------------
// Budget work gate at its own seam (no filesystem).
// ---------------------------------------------------------------------------

#[test]
fn charge_work_is_all_or_nothing_at_the_exact_boundary() {
    let control = CollectionControl::new(None);
    let mut budget = CgroupWalkBudget::new(CgroupWalkLimits {
        work_units: 10,
        ..CgroupWalkLimits::default()
    });
    assert_eq!(budget.charge_work(&control, 10), Ok(()));
    assert_eq!(budget.used.units, 10);
    assert_eq!(
        budget.charge_work(&control, 1),
        Err(CollectionOutcome::Incomplete(CgroupIncomplete::WorkLimit))
    );
    assert_eq!(budget.used.units, 10, "refused charge debits nothing");
    assert_eq!(budget.charge_work(&control, 0), Ok(()), "zero charge fits");
}

#[test]
fn charge_work_honours_cancel_and_deadline_before_limits() {
    let cancelled = CollectionControl::new(None);
    cancelled.cancel();
    let mut budget = CgroupWalkBudget::new(CgroupWalkLimits::default());
    assert_eq!(
        budget.charge_work(&cancelled, 1),
        Err(CollectionOutcome::Cancelled(CollectionStop::OperatorStop))
    );
    assert_eq!(budget.used.units, 0);

    let expired = CollectionControl::new(Some(Instant::now() - Duration::from_secs(1)));
    assert_eq!(
        budget.charge_work(&expired, 1),
        Err(CollectionOutcome::Cancelled(CollectionStop::Deadline))
    );
    assert_eq!(budget.used.units, 0);
}

#[test]
fn live_collection_control_has_one_owner() {
    use quote::ToTokens as _;
    use syn::Item;

    let source = syn::parse_file(include_str!("../../../../src/scope/inventory_cgroup.rs"))
        .expect("live app scope source parses");
    for item in &source.items {
        let ident = match item {
            Item::Enum(item) => &item.ident,
            Item::Struct(item) => &item.ident,
            Item::Type(item) => &item.ident,
            _ => continue,
        };
        assert!(
            ident != "CollectionControl" && ident != "CollectionStop",
            "the app retains a duplicate collection control definition"
        );
    }
    let imports = source
        .items
        .iter()
        .filter_map(|item| match item {
            Item::Use(i) => Some(i.to_token_stream().to_string()),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        imports
            .iter()
            .filter(|i| i.contains("CollectionControl") && i.contains("CollectionStop"))
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["pub (crate) use scopekit_cgroup :: walk :: { CollectionControl , CollectionStop } ;"]
    );
}
