//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Differential test: the ported walk and leaf sampler against the recorded
//! oracle outcomes (`tests/corpus/walk_trees.txt`, captured from the real
//! `next_candidates`/`sample_members`; see `ORACLE.md`).
//!
//! The tree builder below is a second implementation of the oracle's builder
//! (see `oracle/src/walk_area.rs`): the `treesh` pin inside every vector
//! proves both sides built the same tree before walking it. Per-pass
//! (outcome, count) plus the converged union are traversal-order stable;
//! ambiguous sibling locators use `locset=` membership instead of equality.
//! Work units are getdents-batch dependent and pinned only as
//! `units <= limit`; exact charge boundaries are pinned behaviorally by the
//! tight-limit vectors.
//!
//! `needs=nonroot` lines run in a `nobody` child process when the suite runs
//! as root (see `support/nobody.rs`); nothing is skipped.

#[path = "support/codec.rs"]
mod codec;
#[path = "support/nobody.rs"]
mod nobody;

use scopekit_cgroup::walk::{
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

fn fmt_outcome(outcome: CollectionOutcome) -> String {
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

/// The locator's relative path through its `Debug` form, the same shape the
/// oracle reads. Fixture names are ASCII, so `Debug` escaping is the identity.
fn locator_rel(locator: &MemberLocator) -> String {
    let debug = format!("{locator:?}");
    let rest = debug
        .strip_prefix("MemberLocator { relative: \"")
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

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod fixture");
}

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
    let root = sandbox.join(format!("wt-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("root");
    let outside = sandbox.join(format!("wo-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&outside);
    std::fs::create_dir_all(&outside).expect("outside");
    std::fs::create_dir_all(outside.join("odir")).expect("outside dir");
    std::fs::write(outside.join("odir/cgroup.procs"), b"99\n").expect("outside members");
    std::fs::write(outside.join("ofile"), b"99\n").expect("outside file");

    let mut dirs: Vec<PathBuf> = vec![PathBuf::new()];
    match codec::get(spec, "shape") {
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
            for rel in codec::get_or(spec, "dirs", "")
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
    let files_spec = codec::get(spec, "files");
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
    for link in codec::get_or(spec, "links", "")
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
    let (treesh, files) = shape_hash(&root);
    let treesh =
        codec::hash8(format!("{treesh}\nmodes={}", codec::get_or(spec, "modes", "")).as_bytes());
    for mode in codec::get_or(spec, "modes", "")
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
    let raw = codec::get_or(spec, "quota", "inf,inf");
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
    match codec::get_or(spec, "ctl", "fresh") {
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
            let n: usize = other["expire-after:".len()..]
                .parse()
                .expect("expire-after count");
            let start = Instant::now();
            let seen = Arc::new(AtomicUsize::new(0));
            CollectionControl::with_clock(Some(start + Duration::from_secs(60)), move || {
                let prior = seen.fetch_add(1, Ordering::Relaxed);
                if prior < n {
                    start
                } else {
                    start + Duration::from_secs(120)
                }
            })
        }
        other => panic!("bad ctl {other:?}"),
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

#[test]
fn walk_corpus_replays_oracle_outcomes() {
    if nobody::rerun_as_nobody_unless("walk_corpus_replays_oracle_outcomes") {
        return;
    }
    let text = include_str!("corpus/walk_trees.txt");
    let sandbox = tempfile::tempdir().expect("sandbox").keep();
    let mut replayed = 0;
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (input, recorded) = codec::split_line(line);
        let (case, pairs) = codec::parse_input(input, 't');
        let tag = format!("L{}", index + 1);
        let fresh = run_case(&case, &pairs, &sandbox, &tag);
        assert_eq!(fresh, recorded, "walk case {case}");
        replayed += 1;
    }
    let _ = std::fs::remove_dir_all(&sandbox);
    assert_eq!(replayed, 62, "every corpus vector must replay");
}

fn run_case(case: &str, spec: &[(String, String)], sandbox: &Path, tag: &str) -> String {
    let built = build_tree(spec, sandbox, tag);
    let limits = parse_limits_from(codec::get_or(spec, "lim", ""));
    let quota = parse_quota(spec);
    let passes: usize = codec::get_or(spec, "passes", "1").parse().expect("passes");
    let carried = codec::get_or(spec, "budget", "fresh") == "carry";
    let control = make_control(spec);
    let mut root = Arc::new(File::open(&built.root).expect("open root"));

    let mut state = CgroupWalkState::default();
    let mut budget = CgroupWalkBudget::new(limits.clone());
    let mut pass_outcomes: Vec<String> = Vec::new();
    let mut union: BTreeMap<u32, String> = BTreeMap::new();
    for pass in 1..=passes {
        if pass == 2 {
            let between = codec::get_or(spec, "between", "-");
            apply_mutation(&built.root, between);
            if between == "rootreplace" {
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
        "case {case}: work invariant broken"
    );
    assert!(
        budget.used.peak_open_fds <= limits.open_fds,
        "case {case}: fd invariant broken"
    );

    let mut locsets: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    for set in codec::get_or(spec, "locset", "")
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
                "case {case}: locator {rel} for pid {pid} outside {allowed:?}"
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

    if let Some(sample_spec) = spec
        .iter()
        .find(|(k, _)| k == "sample")
        .map(|(_, v)| v.as_str())
    {
        let mut parts = sample_spec.splitn(3, ':');
        let which = parts.next().expect("sample which");
        let sample_budget = parts.next().unwrap_or("fresh");
        let mutation = parts.next().unwrap_or("-");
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
            "case {case}: sample setup walk must converge"
        );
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
                    .unwrap_or_else(|| panic!("case {case}: sample pid {pid} not in setup union"))
                    .clone();
                requests.insert(pid, locator);
            }
        }
        apply_mutation(&built.root, mutation);
        if let Some(second) = spec
            .iter()
            .find(|(k, _)| k == "smut2")
            .map(|(_, v)| v.as_str())
        {
            apply_mutation(&built.root, second);
        }
        if sample_budget == "fresh" {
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
