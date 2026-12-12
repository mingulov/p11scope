//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Walk and leaf-sampling oracle area.
//!
//! Builds synthetic cgroup trees from the case spec, drives the real
//! `next_candidates`/`sample_members` (fresh or carried budgets, optional
//! inter-pass and pre-sample mutations), and formats the outcome. Per-pass
//! pid SETS are traversal-order dependent, so the corpus pins per-pass
//! (outcome, count) plus the converged union; work units are getdents-batch
//! dependent, so the corpus pins the `units <= limit` invariant instead of
//! the count (exact charge boundaries are pinned behaviorally by tight-limit
//! cases; see ORACLE.md).

use crate::codec::{self, get, get_or};
use crate::real_walk::{
    CandidateBatch, CandidateQuota, CgroupWalkBudget, CgroupWalkLimits, CgroupWalkState,
    CollectionControl, CollectionOutcome, MemberLocator, MembershipOutcome, MembershipSamples,
    next_candidates, sample_members,
};
use std::collections::BTreeMap;
use std::fs::File;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

pub fn fmt_outcome(outcome: CollectionOutcome) -> String {
    match outcome {
        CollectionOutcome::Complete => "ok".to_owned(),
        CollectionOutcome::Incomplete(reason) => format!("I:{reason:?}"),
        CollectionOutcome::Cancelled(stop) => format!("C:{stop:?}"),
    }
}

fn fmt_answer(answer: MembershipOutcome) -> String {
    match answer {
        MembershipOutcome::Present => "P".to_owned(),
        MembershipOutcome::AbsentAtLeaf => "A".to_owned(),
        MembershipOutcome::Unknown(reason) => format!("U:{reason:?}"),
        MembershipOutcome::Cancelled(stop) => format!("C:{stop:?}"),
    }
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod fixture");
}

// ---------------------------------------------------------------------------
// Tree builder.
// ---------------------------------------------------------------------------

struct Built {
    root: PathBuf,
    outside: PathBuf,
    treesh: String,
    files: usize,
}

fn write_file(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("fixture parent");
    }
    std::fs::write(path, content).expect("write fixture");
}

/// Canonical shape hash: sorted (relpath, kind, payload) with outside-root
/// link targets canonicalized to OUT, so the hash is stable across runs and
/// machines. Both the oracle and the crate tests compute it; agreement pins
/// that both built the same tree.
fn shape_hash(root: &Path) -> (String, usize) {
    let mut entries: Vec<String> = Vec::new();
    let mut files = 0;
    let mut stack = vec![PathBuf::new()];
    while let Some(rel) = stack.pop() {
        let path = root.join(&rel);
        let metadata = std::fs::symlink_metadata(&path).expect("stat fixture");
        if metadata.file_type().is_symlink() {
            let target = std::fs::read_link(&path).expect("readlink fixture");
            let absolute = if target.is_absolute() {
                target
            } else {
                path.parent().unwrap().join(&target)
            };
            let canonical = absolute
                .strip_prefix(root)
                .map(|rel| format!("->{}", rel.display()))
                .unwrap_or_else(|_| "->OUT".to_owned());
            entries.push(format!("{}|link|{}", rel.display(), canonical));
        } else if metadata.is_dir() {
            entries.push(format!("{}|dir|", rel.display()));
            let mut children: Vec<_> = std::fs::read_dir(&path)
                .expect("list fixture")
                .map(|entry| entry.expect("fixture entry").file_name())
                .collect();
            children.sort();
            for child in children {
                stack.push(rel.join(child));
            }
        } else {
            files += 1;
            let bytes = std::fs::read(&path).expect("read fixture");
            entries.push(format!("{}|file|{}", rel.display(), codec::esc(&bytes)));
        }
    }
    entries.sort();
    (codec::hash8(entries.join("\n").as_bytes()), files)
}

fn build_tree(spec: &[(String, String)], sandbox: &Path, tag: &str) -> Built {
    let root = sandbox.join(format!("wt-{}-{}", std::process::id(), tag));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("root");
    let outside = sandbox.join(format!("wo-{}-{}", std::process::id(), tag));
    let _ = std::fs::remove_dir_all(&outside);
    std::fs::create_dir_all(&outside).expect("outside");
    // Outside fixtures are scaffolding-constant: one directory and one file,
    // both yielding pid 99 if ever (incorrectly) reached.
    std::fs::create_dir_all(outside.join("odir")).expect("outside dir");
    std::fs::write(outside.join("odir/cgroup.procs"), b"99\n").expect("outside members");
    std::fs::write(outside.join("ofile"), b"99\n").expect("outside file");

    let mut dirs: Vec<PathBuf> = vec![PathBuf::new()];
    match get(spec, "shape") {
        flat if flat.starts_with("flat:") => {
            let n: usize = flat[5..].parse().expect("flat count");
            for index in 0..n {
                dirs.push(PathBuf::from(format!("d{index}")));
            }
        }
        chain if chain.starts_with("chain:") => {
            let depth: usize = chain[6..].parse().expect("chain depth");
            let mut rel = PathBuf::new();
            for _ in 0..depth {
                rel = rel.join("d");
                dirs.push(rel.clone());
            }
        }
        "custom" => {
            for rel in get_or(spec, "dirs", "")
                .split(',')
                .filter(|s| !s.is_empty())
            {
                dirs.push(PathBuf::from(rel));
            }
        }
        other => panic!("bad shape {other:?}"),
    }
    for dir in &dirs {
        std::fs::create_dir_all(root.join(dir)).expect("fixture dir");
    }
    // Membership files: `files=<default>;<overrides>`, default `*:<esc>` or
    // `none`; overrides `rel=<esc>` | `rel=-` (absent) | `rel=DIR` (a
    // directory named cgroup.procs). Root is `.`.
    let files_spec = get(spec, "files");
    let mut parts = files_spec.split(';');
    let default = parts.next().unwrap_or("none");
    let mut overrides: BTreeMap<PathBuf, &str> = BTreeMap::new();
    for part in parts {
        let (rel, what) = part.split_once('=').expect("file override");
        overrides.insert(
            if rel == "." {
                PathBuf::new()
            } else {
                PathBuf::from(rel)
            },
            what,
        );
    }
    for dir in &dirs {
        let what = overrides
            .get(dir)
            .copied()
            .unwrap_or_else(|| default.strip_prefix("*:").unwrap_or("-"));
        if what == "-" {
            continue;
        }
        if what == "DIR" {
            std::fs::create_dir(root.join(dir).join("cgroup.procs")).expect("cgroup.procs dir");
            continue;
        }
        write_file(&root.join(dir).join("cgroup.procs"), &codec::expand(what));
    }
    if default != "none" && !default.starts_with("*:") {
        panic!("bad files default {default:?}");
    }
    for link in get_or(spec, "links", "")
        .split(';')
        .filter(|s| !s.is_empty())
    {
        let (rel, kind) = link.split_once(':').expect("link spec");
        let rel = PathBuf::from(rel);
        match kind {
            "OUTDIR" => {
                let _ = std::fs::remove_dir_all(root.join(&rel));
                let _ = std::fs::remove_file(root.join(&rel));
                std::os::unix::fs::symlink(outside.join("odir"), root.join(&rel)).expect("symlink");
            }
            "OUTFILE" => {
                let target = root.join(&rel).join("cgroup.procs");
                let _ = std::fs::remove_file(&target);
                let _ = std::fs::remove_dir_all(&target);
                std::os::unix::fs::symlink(outside.join("ofile"), &target).expect("symlink");
            }
            // Inside-tree file symlink: cgroup.procs -> ./real (same dir).
            // RESOLVE_BENEATH permits it, so only RESOLVE_NO_SYMLINKS
            // refuses; this pins the load-bearing flag.
            "INFILE" => {
                let dir = root.join(&rel);
                std::fs::write(dir.join("real"), b"99\n").expect("inside target");
                let target = dir.join("cgroup.procs");
                let _ = std::fs::remove_file(&target);
                let _ = std::fs::remove_dir_all(&target);
                std::os::unix::fs::symlink("real", &target).expect("symlink");
            }
            other => panic!("bad link kind {other:?}"),
        }
    }
    // The shape hash covers the pre-chmod tree (a 000 directory cannot be
    // listed for hashing); the modes spec itself is hashed in, so both sides
    // still pin the same permission setup. Outcomes pin the modes' effect.
    let (mut treesh, files) = shape_hash(&root);
    treesh = codec::hash8(format!("{treesh}\nmodes={}", get_or(spec, "modes", "")).as_bytes());
    for mode in get_or(spec, "modes", "")
        .split(';')
        .filter(|s| !s.is_empty())
    {
        let (rel, oct) = mode.split_once(':').expect("mode spec");
        let mode = u32::from_str_radix(oct, 8).expect("octal mode");
        set_mode(&root.join(rel), mode);
    }
    Built {
        root,
        outside,
        treesh,
        files,
    }
}

impl Built {
    fn cleanup(&self) {
        // Restore permissions so removal never fails on a 000 fixture.
        let mut stack = vec![self.root.clone()];
        while let Some(path) = stack.pop() {
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755));
            if let Ok(entries) = std::fs::read_dir(&path) {
                for entry in entries.flatten() {
                    stack.push(entry.path());
                }
            }
        }
        let _ = std::fs::remove_dir_all(&self.root);
        let _ = std::fs::remove_dir_all(&self.outside);
        let _ = std::fs::remove_dir_all(self.root.with_extension("graveyard"));
        let _ = std::fs::remove_dir_all(self.root.with_extension("moved-root"));
    }
}

// ---------------------------------------------------------------------------
// Limits, quota, control.
// ---------------------------------------------------------------------------

fn parse_limits(spec: &[(String, String)]) -> CgroupWalkLimits {
    parse_limits_from(get_or(spec, "lim", ""))
}

fn parse_limits_from(spec: &str) -> CgroupWalkLimits {
    let mut limits = CgroupWalkLimits::default();
    for part in spec.split(',').filter(|s| !s.is_empty()) {
        let (key, value) = part.split_once(':').expect("limit mod");
        let value: usize = value.parse().expect("limit value");
        match key {
            "dirs" => limits.directories = value,
            "depth" => limits.depth = value,
            "mem" => limits.members = value,
            "file" => limits.file_bytes = value,
            "total" => limits.total_bytes = value,
            "path" => limits.path_bytes = value,
            "work" => limits.work_units = value,
            "fds" => limits.open_fds = value,
            other => panic!("bad limit {other:?}"),
        }
    }
    limits
}

fn parse_quota(spec: &[(String, String)]) -> CandidateQuota {
    let raw = get_or(spec, "quota", "inf,inf");
    let (candidates, work) = raw.split_once(',').expect("quota pair");
    let parse = |text: &str| {
        if text == "inf" {
            usize::MAX
        } else {
            text.parse().expect("quota value")
        }
    };
    CandidateQuota {
        candidates: parse(candidates),
        work_units: parse(work),
    }
}

fn make_control(spec: &[(String, String)]) -> CollectionControl {
    match get_or(spec, "ctl", "fresh") {
        "fresh" => CollectionControl::new(None),
        "cancelled" => {
            let control = CollectionControl::new(None);
            control.cancel();
            control
        }
        "expired" => CollectionControl::new(Some(Instant::now() - Duration::from_secs(1))),
        "stop1" => {
            CollectionControl::new(None).with_operator_stop_source(Arc::new(AtomicUsize::new(1)))
        }
        "fork" => {
            CollectionControl::new(Some(Instant::now() - Duration::from_secs(1))).without_deadline()
        }
        other if other.starts_with("expire-after:") => {
            // Mid-walk clock expiry: the first N control checks see a
            // live clock, then it flips past the deadline. Both sides
            // build the same deterministic clock from the spec, so the
            // flip lands after each side's own Nth check.
            let n: usize = other["expire-after:".len()..].parse().expect("expire-after count");
            let start = Instant::now();
            let seen = Arc::new(AtomicUsize::new(0));
            CollectionControl::with_clock(
                Some(start + Duration::from_secs(60)),
                move || {
                    let prior = seen.fetch_add(1, Ordering::Relaxed);
                    if prior < n { start } else { start + Duration::from_secs(120) }
                },
            )
        }
        other => panic!("bad ctl {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Runner.
// ---------------------------------------------------------------------------

/// The locator's relative path, read through its `Debug` form: the real
/// `MemberLocator` fields are private, and the oracle takes no liberties
/// with the extracted code. Fixture names are ASCII, so `Debug` escaping
/// is the identity here; the crate-side test reads the same `Debug` shape.
fn locator_rel(locator: &MemberLocator) -> String {
    let debug = format!("{locator:?}");
    let prefix = "MemberLocator { relative: \"";
    let rest = debug
        .strip_prefix(prefix)
        .unwrap_or_else(|| panic!("unexpected locator Debug: {debug:?}"));
    let (path, _) = rest
        .split_once("\", device: ")
        .expect("locator device field");
    if path.is_empty() {
        ".".to_owned()
    } else {
        path.to_owned()
    }
}

fn apply_mutation(root: &Path, mutation: &str) {
    if mutation == "-" {
        return;
    }
    if let Some(spec) = mutation.strip_prefix("rewrite:") {
        let (rel, content) = spec.split_once(':').expect("rewrite spec");
        write_file(
            &root.join(rel).join("cgroup.procs"),
            &codec::expand(content),
        );
        return;
    }
    // Displaced directories leave the walked tree entirely (a sibling
    // graveyard outside the root): a lingering renamed sibling would be a
    // new getdents entry whose visit is modification-order dependent.
    let graveyard = root.with_extension("graveyard");
    if let Some(rel) = mutation.strip_prefix("replace:") {
        let target = root.join(rel);
        let grave = graveyard.join(rel.replace('/', "|"));
        let _ = std::fs::remove_dir_all(&grave);
        if let Some(parent) = grave.parent() {
            std::fs::create_dir_all(parent).expect("graveyard parent");
        }
        std::fs::rename(&target, &grave).expect("move replaced dir");
        std::fs::create_dir_all(&target).expect("recreate dir");
        std::fs::write(target.join("cgroup.procs"), b"99\n").expect("replacement members");
        return;
    }
    if let Some(rel) = mutation.strip_prefix("remove:") {
        let target = root.join(rel);
        let grave = graveyard.join(rel.replace('/', "|"));
        let _ = std::fs::remove_dir_all(&grave);
        if let Some(parent) = grave.parent() {
            std::fs::create_dir_all(parent).expect("graveyard parent");
        }
        std::fs::rename(&target, &grave).expect("move removed dir");
        return;
    }
    if let Some(spec) = mutation.strip_prefix("chmod:") {
        let (rel, oct) = spec.split_once(':').expect("chmod spec");
        set_mode(&root.join(rel), u32::from_str_radix(oct, 8).expect("octal"));
        return;
    }
    if mutation == "rootreplace" {
        let moved = root.with_extension("moved-root");
        let _ = std::fs::remove_dir_all(&moved);
        std::fs::rename(root, &moved).expect("move root");
        std::fs::create_dir_all(root).expect("recreate root");
        std::fs::write(root.join("cgroup.procs"), b"99\n").expect("new root members");
        return;
    }
    panic!("bad mutation {mutation:?}");
}

pub fn run_walk(spec: &[(String, String)], sandbox: &Path, tag: &str) -> String {
    let built = build_tree(spec, sandbox, tag);
    let limits = parse_limits(spec);
    let quota = parse_quota(spec);
    let passes: usize = get_or(spec, "passes", "1").parse().expect("passes");
    assert!((1..=50).contains(&passes), "passes out of range");
    let carried = get_or(spec, "budget", "fresh") == "carry";
    let control = make_control(spec);
    let mut root = Arc::new(File::open(&built.root).expect("open root"));

    let mut state = CgroupWalkState::default();
    let mut budget = CgroupWalkBudget::new(limits.clone());
    let mut pass_outcomes: Vec<String> = Vec::new();
    let mut union: BTreeMap<u32, String> = BTreeMap::new();
    for pass in 1..=passes {
        if pass == 2 {
            let between = get_or(spec, "between", "-");
            apply_mutation(&built.root, between);
            if between == "rootreplace" {
                // A renamed-away root keeps its identity under the retained
                // FD; only a reopened root (the operator's new handle) trips
                // the walk's root-key check.
                root = Arc::new(File::open(&built.root).expect("reopen root"));
            }
        }
        if !carried {
            budget = CgroupWalkBudget::new(limits.clone());
        }
        let batch: CandidateBatch =
            next_candidates(&root, &mut state, &mut budget, &control, quota);
        for (pid, locator) in &batch.candidates {
            union.entry(*pid).or_insert_with(|| locator_rel(locator));
        }
        pass_outcomes.push(format!(
            "{}:{}",
            fmt_outcome(batch.outcome),
            batch.candidates.len()
        ));
    }
    assert!(
        budget.used.units <= limits.work_units,
        "work invariant broken: {} > {}",
        budget.used.units,
        limits.work_units
    );
    assert!(
        budget.used.peak_open_fds <= limits.open_fds,
        "fd invariant broken: {} > {}",
        budget.used.peak_open_fds,
        limits.open_fds
    );

    // Order-ambiguous locators: `locset=<pid>:<rel,rel>` asserts the actual
    // locator is a member of the set and prints the set, so the corpus stays
    // stable across filesystems with different getdents orders. The crate-side
    // test enforces the same membership.
    let mut locsets: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    for set in get_or(spec, "locset", "")
        .split(';')
        .filter(|s| !s.is_empty())
    {
        let (pid, rels) = set.split_once(':').expect("locset spec");
        let pid: u32 = pid.parse().expect("locset pid");
        locsets.insert(pid, rels.split(',').map(str::to_owned).collect());
    }
    let mut union_parts: Vec<String> = Vec::new();
    for (pid, rel) in &union {
        if let Some(allowed) = locsets.get(pid) {
            assert!(
                allowed.iter().any(|candidate| candidate == rel),
                "locator {rel} for pid {pid} outside {allowed:?}"
            );
            union_parts.push(format!("{pid}@{{{}}}", allowed.join(",")));
        } else {
            union_parts.push(format!("{pid}@{rel}"));
        }
    }
    let mut outcome = format!(
        "p={} u={} un={} dirs={} members={} path={} membytes={} peak={} treesh={} files={}",
        pass_outcomes.join("|"),
        union_parts.join(","),
        union.len(),
        budget.used.directories,
        budget.used.members,
        budget.used.path_bytes,
        budget.used.membership_bytes,
        budget.used.peak_open_fds,
        built.treesh,
        built.files,
    );

    // Optional leaf-sampling phase over the converged union.
    if let Some(sample_spec) = spec
        .iter()
        .find(|(k, _)| k == "sample")
        .map(|(_, v)| v.as_str())
    {
        let mut parts = sample_spec.splitn(3, ':');
        let which = parts.next().expect("sample which");
        let sample_budget = parts.next().unwrap_or("fresh");
        let mutation = parts.next().unwrap_or("-");
        // Resolve request locators through a fresh unlimited walk (stable
        // while the tree is unmutated); explicit `loc=` overrides the map.
        let mut resolve_budget = CgroupWalkBudget::new(CgroupWalkLimits::default());
        let mut resolve_state = CgroupWalkState::default();
        let resolve_control = CollectionControl::new(None);
        let resolved = next_candidates(
            &root,
            &mut resolve_state,
            &mut resolve_budget,
            &resolve_control,
            CandidateQuota {
                candidates: usize::MAX,
                work_units: usize::MAX,
            },
        );
        assert_eq!(
            format!("{:?}", resolved.outcome),
            "Complete",
            "sample setup walk must converge"
        );
        // Requests always reuse locators from the setup walk: the real
        // `MemberLocator` has no public constructor, and ghost pids are
        // covered by rewriting a leaf between setup and sampling.
        let mut requests: BTreeMap<u32, MemberLocator> = BTreeMap::new();
        for item in which.split(',') {
            if item == "auto" {
                for (pid, locator) in &resolved.candidates {
                    requests.insert(*pid, locator.clone());
                }
            } else {
                let pid: u32 = item.parse().expect("sample pid");
                let locator = resolved
                    .candidates
                    .get(&pid)
                    .unwrap_or_else(|| panic!("sample pid {pid} not in setup union"))
                    .clone();
                requests.insert(pid, locator);
            }
        }
        apply_mutation(&built.root, mutation);
        // A second pre-sample mutation slot (`smut2=`): one mutation cannot
        // both break a leaf and reshape another for exhaustion.
        if let Some(second) = spec
            .iter()
            .find(|(k, _)| k == "smut2")
            .map(|(_, v)| v.as_str())
        {
            apply_mutation(&built.root, second);
        }
        if sample_budget == "fresh" {
            // `slim=` overrides the sample-phase limits (default: the walk's).
            let sample_limits = spec
                .iter()
                .find(|(k, _)| k == "slim")
                .map(|(_, v)| parse_limits_from(v))
                .unwrap_or_else(|| limits.clone());
            budget = CgroupWalkBudget::new(sample_limits);
        }
        let samples: MembershipSamples = sample_members(&root, &requests, &mut budget, &control);
        let mut answers: Vec<String> = Vec::new();
        for pid in requests.keys() {
            answers.push(format!("{pid}:{}", fmt_answer(samples.answer(*pid))));
        }
        // Sample-phase work: the post-sample budget counters (units excluded:
        // getdents-batch dependent like the walk's). Without this, sample-side
        // charging (re-charge vs dedup, group costs) would be unpinned.
        outcome.push_str(&format!(
            " sans={} sout={} swork={}/{}/{}/{}/{}",
            answers.join(","),
            fmt_outcome(samples.outcome),
            samples.work.directories,
            samples.work.members,
            samples.work.membership_bytes,
            samples.work.path_bytes,
            samples.work.peak_open_fds,
        ));
    }
    built.cleanup();
    outcome
}
