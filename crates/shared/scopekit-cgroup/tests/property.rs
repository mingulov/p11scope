//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Property tests: resume equivalence, bounded invariants, and fuzz shaping.
//!
//! - A quota-sliced walk resumed to completion converges to exactly the
//!   unbounded walk's union AND to the planted-pid model, for candidate and
//!   work slices alike (the work-slice mechanism the corpus pins only
//!   behaviorally, since per-pass counts are getdents-batch dependent).
//! - Tight random limits never break the budget invariants, and every pass
//!   under them returns (no hang, no over-limit counter).
//! - The membership parser never panics on arbitrary bytes and its outcomes
//!   stay well-formed (finite reasons, canonical hints).
//! - The endpoint engine terminates on arbitrary scripts with no handle
//!   leaks and at most one open handle.
//!
//! All randomness is seeded xorshift (no new dependencies); every case is
//! reproducible from its seed.

#[path = "support/codec.rs"]
mod codec;
#[path = "support/scripted.rs"]
mod scripted;

use scopekit_cgroup::acquire::acquire_endpoint_sample;
use scopekit_cgroup::membership::{ParseStatus, parse_cgroup_membership};
use scopekit_cgroup::walk::{
    CandidateQuota, CgroupWalkBudget, CgroupWalkLimits, CgroupWalkState, CollectionControl,
    CollectionOutcome, next_candidates,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}

fn locator_rel(locator: &scopekit_cgroup::walk::MemberLocator) -> String {
    let debug = format!("{locator:?}");
    let rest = debug
        .strip_prefix("MemberLocator { relative: \"")
        .expect("locator Debug shape");
    let (path, _) = rest.split_once("\", device: ").expect("device field");
    if path.is_empty() { ".".to_owned() } else { path.to_owned() }
}

// ---------------------------------------------------------------------------
// Generated trees with a planted-pid model.
// ---------------------------------------------------------------------------

struct GenTree {
    root: PathBuf,
    /// Planted pid -> rel for every REGULAR cgroup.procs written (pids unique).
    model: BTreeMap<u32, String>,
}

fn gen_tree(seed: u64, sandbox: &Path) -> GenTree {
    let mut rng = Rng(seed);
    let root = sandbox.join(format!("prop-{seed}"));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("root");
    let outside = sandbox.join(format!("prop-out-{seed}"));
    let _ = std::fs::remove_dir_all(&outside);
    std::fs::create_dir_all(&outside).expect("outside");
    std::fs::write(outside.join("cgroup.procs"), b"999983\n").expect("outside members");

    // Random directory set: flat siblings plus nested chains.
    let mut dirs: Vec<PathBuf> = vec![PathBuf::new()];
    let flats = rng.below(6);
    for index in 0..flats {
        dirs.push(PathBuf::from(format!("f{index}")));
    }
    let mut chain = PathBuf::new();
    for _ in 0..rng.below(7) {
        chain = chain.join(format!("c{}", rng.below(3)));
        if !dirs.contains(&chain) {
            dirs.push(chain.clone());
        }
    }
    // A branchy subtree.
    if rng.below(2) == 0 {
        for rel in ["b", "b/x", "b/y", "b/y/z"] {
            let rel = PathBuf::from(rel);
            if !dirs.contains(&rel) {
                dirs.push(rel);
            }
        }
    }
    for dir in &dirs {
        std::fs::create_dir_all(root.join(dir)).expect("dir");
    }

    let mut model: BTreeMap<u32, String> = BTreeMap::new();
    let mut used: BTreeSet<u32> = BTreeSet::new();
    let mut fresh_pid = |rng: &mut Rng| loop {
        let pid = 1000 + (rng.next() % 900_000) as u32;
        if used.insert(pid) {
            return pid;
        }
    };
    // Occasional escape links (outside pid 999983 must never be collected).
    if rng.below(3) == 0 && !dirs.contains(&PathBuf::from("esc")) {
        std::os::unix::fs::symlink(&outside, root.join("esc")).expect("symlink");
    }
    for dir in &dirs {
        let roll = rng.below(10);
        if roll == 0 {
            continue; // Missing cgroup.procs.
        }
        if roll == 1 {
            std::fs::create_dir(root.join(dir).join("cgroup.procs")).expect("procs dir");
            continue;
        }
        let mut content = String::new();
        for _ in 0..rng.below(4) {
            match rng.below(8) {
                0 => content.push_str("0\n"), // Malformed: never collected.
                1 => content.push_str("nope\n"), // Malformed: never collected.
                _ => {
                    let pid = fresh_pid(&mut rng);
                    content.push_str(&format!("{pid}\n"));
                    let rel = if dir.as_os_str().is_empty() {
                        ".".to_owned()
                    } else {
                        dir.display().to_string()
                    };
                    model.insert(pid, rel);
                }
            }
        }
        std::fs::write(root.join(dir).join("cgroup.procs"), &content).expect("members");
    }
    GenTree { root, model }
}

impl GenTree {
    fn cleanup(&self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }

    fn unbounded(&self) -> BTreeMap<u32, String> {
        let root = Arc::new(File::open(&self.root).expect("open root"));
        let mut state = CgroupWalkState::default();
        let mut budget = CgroupWalkBudget::new(CgroupWalkLimits::default());
        let batch = next_candidates(
            &root,
            &mut state,
            &mut budget,
            &CollectionControl::new(None),
            CandidateQuota {
                candidates: usize::MAX,
                work_units: usize::MAX,
            },
        );
        // Generated trees always converge in one unbounded pass; reasons may
        // be sticky (missing files, malformed lines) but never terminal.
        assert!(
            !matches!(batch.outcome, CollectionOutcome::Cancelled(_)),
            "unbounded pass cancelled"
        );
        batch
            .candidates
            .iter()
            .map(|(pid, locator)| (*pid, locator_rel(locator)))
            .collect()
    }

    fn resume(&self, quota: CandidateQuota) -> BTreeMap<u32, String> {
        let root = Arc::new(File::open(&self.root).expect("open root"));
        let mut state = CgroupWalkState::default();
        let mut union: BTreeMap<u32, String> = BTreeMap::new();
        for _ in 0..500 {
            let mut budget = CgroupWalkBudget::new(CgroupWalkLimits::default());
            let batch = next_candidates(
                &root,
                &mut state,
                &mut budget,
                &CollectionControl::new(None),
                quota,
            );
            for (pid, locator) in &batch.candidates {
                union.entry(*pid).or_insert_with(|| locator_rel(locator));
            }
            match batch.outcome {
                CollectionOutcome::Incomplete(
                    scopekit_cgroup::walk::CgroupIncomplete::DiscoverySlice,
                ) => continue,
                _ => break,
            }
        }
        union
    }
}

#[test]
fn sliced_walks_converge_to_the_unbounded_union_and_model() {
    let sandbox = tempfile::tempdir().expect("sandbox").keep();
    for seed in [1u64, 7, 42, 99, 1234, 77777, 20261212, 555] {
        let tree = gen_tree(seed, &sandbox);
        let unbounded = tree.unbounded();
        assert_eq!(
            unbounded, tree.model,
            "seed {seed}: unbounded walk must match the planted model"
        );
        for candidates in [1, 2, 3] {
            let resumed = tree.resume(CandidateQuota {
                candidates,
                work_units: usize::MAX,
            });
            assert_eq!(
                resumed, tree.model,
                "seed {seed}: candidate-sliced resume (quota {candidates}) must converge"
            );
        }
        for work in [40, 120, 1000] {
            let resumed = tree.resume(CandidateQuota {
                candidates: usize::MAX,
                work_units: work,
            });
            assert_eq!(
                resumed, tree.model,
                "seed {seed}: work-sliced resume (quota {work}) must converge"
            );
        }
        tree.cleanup();
    }
    let _ = std::fs::remove_dir_all(&sandbox);
}

#[test]
fn work_slice_fires_and_resume_converges_on_a_fixed_tree() {
    // The corpus pins candidate slices exactly but work slices only
    // behaviorally (per-pass counts are getdents-batch dependent). This test
    // pins the work-slice MECHANISM on a fixed tree with a wide margin: the
    // tree costs ~45 units, the quota is 30, and batching varies by single
    // units — so the first pass must slice, and the resume must converge.
    let sandbox = tempfile::tempdir().expect("sandbox").keep();
    let root = sandbox.join("slice");
    std::fs::create_dir_all(&root).expect("root");
    for (dir, pid) in [("", 11), ("a", 12), ("b", 13), ("c", 14)] {
        let dir = root.join(dir);
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(dir.join("cgroup.procs"), format!("{pid}\n")).expect("members");
    }
    let model: BTreeMap<u32, String> =
        [(11, "."), (12, "a"), (13, "b"), (14, "c")]
            .into_iter()
            .map(|(pid, rel)| (pid, rel.to_owned()))
            .collect();
    let handle = Arc::new(File::open(&root).expect("open root"));
    let mut state = CgroupWalkState::default();
    let mut budget = CgroupWalkBudget::new(CgroupWalkLimits::default());
    let first = next_candidates(
        &handle,
        &mut state,
        &mut budget,
        &CollectionControl::new(None),
        CandidateQuota {
            candidates: usize::MAX,
            work_units: 30,
        },
    );
    assert_eq!(
        first.outcome,
        CollectionOutcome::Incomplete(
            scopekit_cgroup::walk::CgroupIncomplete::DiscoverySlice
        ),
        "the first pass must hit the work slice, not complete"
    );
    let mut union: BTreeMap<u32, String> = BTreeMap::new();
    for (pid, locator) in &first.candidates {
        union.insert(*pid, locator_rel(locator));
    }
    for _ in 0..50 {
        let mut budget = CgroupWalkBudget::new(CgroupWalkLimits::default());
        let batch = next_candidates(
            &handle,
            &mut state,
            &mut budget,
            &CollectionControl::new(None),
            CandidateQuota {
                candidates: usize::MAX,
                work_units: 30,
            },
        );
        for (pid, locator) in &batch.candidates {
            union.entry(*pid).or_insert_with(|| locator_rel(locator));
        }
        if !matches!(
            batch.outcome,
            CollectionOutcome::Incomplete(
                scopekit_cgroup::walk::CgroupIncomplete::DiscoverySlice
            )
        ) {
            break;
        }
    }
    assert_eq!(union, model, "work-sliced resume must converge");
    let _ = std::fs::remove_dir_all(&sandbox);
}

#[test]
fn tight_random_limits_keep_every_budget_invariant() {
    let sandbox = tempfile::tempdir().expect("sandbox").keep();
    for seed in [3u64, 11, 777] {
        let tree = gen_tree(seed, &sandbox);
        let mut rng = Rng(seed ^ 0x9e37);
        for _ in 0..30 {
            let limits = CgroupWalkLimits {
                directories: 1 + rng.below(10),
                depth: rng.below(6),
                members: rng.below(6),
                file_bytes: rng.below(30),
                total_bytes: rng.below(60),
                path_bytes: rng.below(40),
                work_units: rng.below(120),
                open_fds: 2 + rng.below(10),
            };
            let root = Arc::new(File::open(&tree.root).expect("open root"));
            let mut state = CgroupWalkState::default();
            let mut budget = CgroupWalkBudget::new(limits.clone());
            for _ in 0..50 {
                let batch = next_candidates(
                    &root,
                    &mut state,
                    &mut budget,
                    &CollectionControl::new(None),
                    CandidateQuota {
                        candidates: usize::MAX,
                        work_units: usize::MAX,
                    },
                );
                assert!(
                    budget.used.units <= limits.work_units,
                    "seed {seed}: work over limit"
                );
                assert!(
                    budget.used.peak_open_fds <= limits.open_fds,
                    "seed {seed}: fds over limit"
                );
                assert!(
                    budget.used.members <= limits.members,
                    "seed {seed}: members over limit"
                );
                assert!(
                    budget.used.directories <= limits.directories,
                    "seed {seed}: directories over limit"
                );
                assert!(
                    budget.used.path_bytes <= limits.path_bytes,
                    "seed {seed}: path bytes over limit"
                );
                assert!(
                    budget.used.membership_bytes <= limits.total_bytes,
                    "seed {seed}: total bytes over limit"
                );
                match batch.outcome {
                    CollectionOutcome::Complete => break,
                    CollectionOutcome::Incomplete(_) => {
                        // A carried budget may pin the walk at a limit;
                        // restart the allowance and keep probing invariants.
                        budget = CgroupWalkBudget::new(limits.clone());
                    }
                    CollectionOutcome::Cancelled(_) => panic!("seed {seed}: unexpected cancel"),
                }
            }
        }
        tree.cleanup();
    }
    let _ = std::fs::remove_dir_all(&sandbox);
}

// ---------------------------------------------------------------------------
// Parser fuzz: total, finite, canonical.
// ---------------------------------------------------------------------------

#[test]
fn parser_is_total_and_well_formed_on_arbitrary_bytes() {
    let mut rng = Rng(0xC610);
    for round in 0..2000 {
        let len = match rng.below(20) {
            0 => rng.below(3),
            1 => 16_384 + rng.below(4) - 2,
            _ => rng.below(200),
        };
        let input = if rng.below(3) == 0 {
            // Biased alphabet: hit grammars, separators, and escapes often.
            const ALPHA: &[u8] = b"0:/\n-.scopekubepdcr_\\xABCDEF0189";
            (0..len).map(|_| ALPHA[rng.below(ALPHA.len())]).collect()
        } else {
            rng.bytes(len)
        };
        let membership = parse_cgroup_membership(&input);
        match membership.status {
            ParseStatus::Recognized => {
                assert!(
                    membership.reason.is_none(),
                    "round {round}: recognized carries no reason"
                );
                assert!(
                    membership.container.is_some() || membership.pod.is_some(),
                    "round {round}: recognized names a hint"
                );
                if let Some(hint) = membership.container {
                    let id = hint.id.as_str();
                    assert_eq!(id.len(), 64, "round {round}: id length");
                    assert!(
                        id.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
                        "round {round}: id canonical"
                    );
                }
                if let Some(hint) = membership.pod {
                    let uid = hint.uid.as_str();
                    assert_eq!(uid.len(), 36, "round {round}: uid length");
                    assert!(
                        uid.bytes().enumerate().all(|(i, b)| {
                            [8, 13, 18, 23].contains(&i) && b == b'-'
                                || ![8, 13, 18, 23].contains(&i)
                                    && b.is_ascii_hexdigit()
                                    && !b.is_ascii_uppercase()
                        }),
                        "round {round}: uid canonical"
                    );
                }
            }
            ParseStatus::Unrecognized => {
                assert_eq!(
                    membership.reason,
                    Some(scopekit_cgroup::membership::ParseReason::Unrecognized),
                    "round {round}: unrecognized reason"
                );
                assert!(membership.container.is_none() && membership.pod.is_none());
            }
            ParseStatus::Refused => {
                assert!(
                    membership.reason.is_some(),
                    "round {round}: refused names a reason"
                );
                assert!(membership.container.is_none() && membership.pod.is_none());
            }
        }
        // The refusal vocabulary is finite and path-free by construction:
        // every Debug form is one of the known variant names.
        let debug = format!("{:?}", membership.reason);
        assert!(
            debug == "None"
                || [
                    "ByteLimit",
                    "RowLimit",
                    "ComponentLimit",
                    "ComponentTooLong",
                    "Malformed",
                    "MalformedEscape",
                    "HierarchyUnsupported",
                    "MembershipAmbiguous",
                    "Unrecognized",
                    "AmbiguousPattern",
                ]
                .iter()
                .any(|name| debug == format!("Some({name})")),
            "round {round}: finite reason Debug"
        );
    }
}

// ---------------------------------------------------------------------------
// Engine fuzz: terminates, leaks nothing, opens at most one handle.
// ---------------------------------------------------------------------------

#[test]
fn engine_terminates_cleanly_on_arbitrary_scripts() {
    let mut rng = Rng(0xAC9E);
    for round in 0..500 {
        let deadline = if rng.below(10) == 0 {
            Instant::now() - Duration::from_secs(1)
        } else {
            Instant::now() + Duration::from_secs(30)
        };
        let shared = scripted::Shared::new(deadline);
        shared.liveness.set(
            [
                scripted::Liveness::Alive,
                scripted::Liveness::Alive,
                scripted::Liveness::Alive,
                scripted::Liveness::Exited,
                scripted::Liveness::Unknown,
            ][rng.below(5)],
        );
        shared.cancelled.set(rng.below(10) == 0);
        let mut scripts = std::collections::VecDeque::new();
        for _ in 0..2 {
            if rng.below(12) == 0 {
                scripts.push_back(None);
                continue;
            }
            let data_len = rng.below(100);
            let data = rng.bytes(data_len);
            let mut steps = String::new();
            let step_count = 1 + rng.below(4);
            for _ in 0..step_count {
                if !steps.is_empty() {
                    steps.push(',');
                }
                let roll = rng.below(10);
                if roll <= 5 {
                    steps.push_str(["E", "X", "C", "K", "P", "D*"][roll]);
                } else {
                    let n = rng.below(40);
                    steps.push_str(&format!("D{n}"));
                }
            }
            // Scripts may end mid-stream; the engine must still terminate.
            // (An E-less script that exhausts its steps panics by design of
            // the scaffolding, so always terminate the script.)
            if !steps.split(',').any(|s| s == "E" || s == "X") {
                steps.push_str(",E");
            }
            scripts.push_back(Some((data, scripted::parse_steps(&steps))));
        }
        let mut source = scripted::ScriptedSource {
            shared: shared.clone(),
            scripts,
            opens: 0,
        };
        let result = acquire_endpoint_sample(&mut source);
        assert_eq!(shared.live.get(), 0, "round {round}: handle leak");
        assert!(shared.peak.get() <= 1, "round {round}: peak handles");
        assert!(source.opens <= 2, "round {round}: open count");
        if let Ok(sample) = result {
            assert!(sample.started <= sample.ended, "round {round}: interval");
        }
    }
}

#[test]
fn codec_round_trips_and_expands_deterministically() {
    let mut rng = Rng(0xC0DEC);
    for _ in 0..500 {
        let len = rng.below(120);
        let bytes = rng.bytes(len);
        assert_eq!(codec::unesc(&codec::esc(&bytes)), bytes, "esc round-trip");
    }
    // Repeat blocks expand deterministically and hash-stably.
    assert_eq!(
        codec::expand("a{{R:\\n:3}}b"),
        b"a\n\n\nb".to_vec(),
        "repeat expansion"
    );
    assert_eq!(
        codec::hash8(b"a\n\n\nb"),
        codec::hash8(&codec::expand("a{{R:\\n:3}}b")),
        "expansion hash stability"
    );
}
