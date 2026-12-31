//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! An unanswered witness question is asked again in the next pass; an
//! answered no stays a no. Two overlay keys under a window of one: the
//! small shape of a refused set the window cannot cover at once.

use super::accepted::witness_overlay_refused;
use crate::discovery::identity::{PinnedObjectId, test_fixture};
use crate::discovery::overlay_witness::{
    SweepWitness, WitnessFailure, WitnessVerdict, counts_for_rotation,
};
use crate::discovery::scan::CaptureWorkBudget;
use crate::discovery::sweep_attribution::{
    KnownKeyIndex, MappedIdentities, ObjectChecks, RangeProof,
};
use scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC;
use scopekit_identity::file::keys::StatFileId;
use scopekit_identity::file::mapped::MappedFile;
use scopekit_procfs::maps::{Device, MapEntry, ObjectKey};
use std::collections::{BTreeMap, VecDeque};

const KEY_A: u64 = 7_001;
const KEY_B: u64 = 7_002;

fn key(inode: u64) -> ObjectKey {
    ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode,
    }
}

fn maps_text() -> String {
    let line = |start: u64, perms: &str, inode: u64, path: &str| {
        format!(
            "{start:x}-{:x} {perms} 00000000 08:01 {inode} {path}\n",
            start + 0x1000
        )
    };
    line(0x1000_0000, "r--p", KEY_A, "/merged/liba.so")
        + &line(0x1000_1000, "r-xp", KEY_A, "/merged/liba.so")
        + &line(0x2000_0000, "r--p", KEY_B, "/merged/libb.so")
        + &line(0x2000_1000, "r-xp", KEY_B, "/merged/libb.so")
}

struct Checks;

impl ObjectChecks for Checks {
    fn nonunique_inodes(&self, _: PinnedObjectId) -> Result<Option<&'static str>, String> {
        Ok(None)
    }
    fn unchanged(&self, _: PinnedObjectId) -> Result<bool, String> {
        Ok(true)
    }
    fn mapped_identity(&self, _: PinnedObjectId) -> Result<MappedFile, String> {
        Ok(MappedFile {
            identity: StatFileId::from_word(37, KEY_A, None),
            fs_magic: Some(OVERLAYFS_SUPER_MAGIC),
        })
    }
}

/// A witness with scripted answers in call order, asking one candidate
/// per pass so the rotation between the two keys is visible.
struct Script {
    verdicts: VecDeque<WitnessVerdict>,
    asked: Vec<ObjectKey>,
    returned: Vec<WitnessVerdict>,
}

impl Script {
    fn saying(verdicts: Vec<WitnessVerdict>) -> Self {
        Self {
            verdicts: verdicts.into(),
            asked: Vec::new(),
            returned: Vec::new(),
        }
    }
}

impl SweepWitness for Script {
    fn prove(
        &mut self,
        _pid: u32,
        _file: &std::fs::File,
        _held: &MappedFile,
        key: ObjectKey,
        _ranges: &[(u64, u64)],
        _budget: &mut CaptureWorkBudget,
    ) -> WitnessVerdict {
        let verdict = self
            .verdicts
            .pop_front()
            .unwrap_or(WitnessVerdict::OtherFile);
        self.asked.push(key);
        self.returned.push(verdict);
        verdict
    }

    fn queries_per_pass(&self) -> u32 {
        1
    }
}

struct World {
    entries: Vec<MapEntry>,
    index: KnownKeyIndex,
    pins: crate::discovery::identity::PinnedObjects,
    _dir: tempfile::TempDir,
}

fn world() -> World {
    let dir = tempfile::tempdir().unwrap();
    let mut pins = None;
    for (name, ino) in [("liba.so", KEY_A), ("libb.so", KEY_B)] {
        let path = dir.path().join(name);
        std::fs::write(&path, b"bytes").unwrap();
        let pin = test_fixture::real_scan_pin(&path, Some(key(ino)), 0, "0123");
        match pins.as_mut() {
            None => pins = Some(pin),
            Some(pins) => assert!(pins.absorb(pin).is_empty()),
        }
    }
    let pins = pins.unwrap();
    let objects: BTreeMap<ObjectKey, PinnedObjectId> = pins
        .pinned()
        .map(|summary| (summary.key, summary.id))
        .collect();
    assert_eq!(objects.len(), 2);
    let modules: Vec<(ObjectKey, Option<PinnedObjectId>)> =
        objects.iter().map(|(key, id)| (*key, Some(*id))).collect();
    let (index, refused) = KnownKeyIndex::build(modules, &objects, [], &Checks);
    assert!(refused.is_empty());
    assert!(index.is_overlay_key(key(KEY_A)));
    assert!(index.is_overlay_key(key(KEY_B)));
    let entries = scopekit_procfs::maps::parse_maps(maps_text().as_bytes()).unwrap();
    assert_eq!(entries.len(), 4);
    World {
        entries,
        index,
        pins,
        _dir: dir,
    }
}

/// The ladder refused every range again: a fresh pass starts from that.
fn refused(entries: &[MapEntry]) -> MappedIdentities {
    entries
        .iter()
        .map(|entry| ((entry.start, entry.end), RangeProof::OverlayRefused))
        .collect()
}

/// One pass over the world, advancing the window start by what the
/// product counts for the rotation, exactly as the driver does with
/// the witness's answers (`IdentityRunShared::advance_witness_rotation`
/// adds that count to the start and keeps this pass's refused count).
fn pass(
    world: &World,
    witness: &mut Script,
    budget: &mut CaptureWorkBudget,
    start: &mut u64,
    denominator: &mut usize,
) -> MappedIdentities {
    let mut mapped = refused(&world.entries);
    let mut refused_counter = 0;
    let known = witness.returned.len();
    witness_overlay_refused(
        42,
        &mut mapped,
        &world.entries,
        &world.index,
        &world.pins,
        witness,
        budget,
        *start,
        *denominator,
        &mut refused_counter,
    );
    let advanced: u32 = witness.returned[known..]
        .iter()
        .map(|verdict| u32::from(counts_for_rotation(*verdict)))
        .sum();
    *start += u64::from(advanced);
    *denominator = refused_counter;
    mapped
}

fn witnessed(mapped: &MappedIdentities, key: ObjectKey, entries: &[MapEntry]) -> bool {
    entries
        .iter()
        .filter(|entry| ObjectKey::of(entry) == key)
        .all(|entry| mapped.get(&(entry.start, entry.end)) == Some(&RangeProof::Witnessed))
}

fn dead(mapped: &MappedIdentities, key: ObjectKey, entries: &[MapEntry]) -> bool {
    entries
        .iter()
        .filter(|entry| ObjectKey::of(entry) == key)
        .all(|entry| mapped.get(&(entry.start, entry.end)) == Some(&RangeProof::WitnessDead))
}

/// R77: the kernel gave no answer in this pass (load shed the run),
/// so the same question is asked again in the next pass instead of
/// waiting a whole rotation, and the pass after it resumes past it.
#[test]
fn an_unanswered_witness_question_is_asked_again_in_the_next_pass() {
    use WitnessVerdict::*;
    let world = world();
    let mut budget = CaptureWorkBudget::default();
    let mut witness = Script::saying(vec![
        Failed(WitnessFailure::Unavailable),
        SameFile,
        SameFile,
    ]);
    // Steady state: the previous pass refused both keys, so the window
    // covers one of them (a zero denominator bootstraps to all).
    let (mut start, mut denominator) = (0, 2);
    let first = pass(
        &world,
        &mut witness,
        &mut budget,
        &mut start,
        &mut denominator,
    );
    assert_eq!(witness.asked, [key(KEY_A)]);
    assert!(!witnessed(&first, key(KEY_A), &world.entries));
    let second = pass(
        &world,
        &mut witness,
        &mut budget,
        &mut start,
        &mut denominator,
    );
    assert_eq!(
        witness.asked,
        [key(KEY_A), key(KEY_A)],
        "the unanswered question is asked again, not skipped for a cycle"
    );
    assert!(
        witnessed(&second, key(KEY_A), &world.entries),
        "the late answer joins"
    );
    let third = pass(
        &world,
        &mut witness,
        &mut budget,
        &mut start,
        &mut denominator,
    );
    assert_eq!(witness.asked, [key(KEY_A), key(KEY_A), key(KEY_B)]);
    assert!(witnessed(&third, key(KEY_B), &world.entries));
}

/// R77: the witness is dead (a final failure), so the candidate is not
/// asked again: the rotation advances past it, and the range keeps the
/// dead proof instead of joining.
#[test]
fn a_dead_witness_is_not_asked_again() {
    use WitnessVerdict::*;
    let world = world();
    let mut budget = CaptureWorkBudget::default();
    let mut witness = Script::saying(vec![Failed(WitnessFailure::Dead), SameFile]);
    let (mut start, mut denominator) = (0, 2);
    let first = pass(
        &world,
        &mut witness,
        &mut budget,
        &mut start,
        &mut denominator,
    );
    assert_eq!(witness.asked, [key(KEY_A)]);
    assert!(
        dead(&first, key(KEY_A), &world.entries),
        "the dead answer marks the range"
    );
    let second = pass(
        &world,
        &mut witness,
        &mut budget,
        &mut start,
        &mut denominator,
    );
    assert_eq!(
        witness.asked,
        [key(KEY_A), key(KEY_B)],
        "a dead witness is not asked again"
    );
    assert!(witnessed(&second, key(KEY_B), &world.entries));
}

/// R77: the kernel answered no, so the candidate is never asked again
/// and never joins; the next pass goes on to the next candidate.
#[test]
fn an_answered_no_is_not_asked_again() {
    use WitnessVerdict::*;
    let world = world();
    let mut budget = CaptureWorkBudget::default();
    let mut witness = Script::saying(vec![OtherFile, SameFile]);
    let (mut start, mut denominator) = (0, 2);
    let first = pass(
        &world,
        &mut witness,
        &mut budget,
        &mut start,
        &mut denominator,
    );
    assert_eq!(witness.asked, [key(KEY_A)]);
    assert!(!witnessed(&first, key(KEY_A), &world.entries));
    let second = pass(
        &world,
        &mut witness,
        &mut budget,
        &mut start,
        &mut denominator,
    );
    assert_eq!(witness.asked, [key(KEY_A), key(KEY_B)]);
    assert!(
        !witnessed(&second, key(KEY_A), &world.entries),
        "the answered no never joins"
    );
    assert!(witnessed(&second, key(KEY_B), &world.entries));
}
