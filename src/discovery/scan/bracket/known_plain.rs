//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/scan/bracket.rs
//!
//! Mapped files that an earlier scan of this capture proved not to be
//! providers. Most processes map only such files; opening and proving each of
//! them again costs a scan far more than reading the maps. A file is known no
//! longer than the facts of it are used (see `file_facts_fresh`).

use super::*;

/// The mapped objects of `groups` that need no open: the file behind the
/// mapping is unchanged since a scan examined it whole and found no hooked
/// export in it.
///
/// The file is identified through the mapping itself, by one `stat` each under
/// one proof of the process, so a path, a mount or a root plays no part. Files
/// on overlayfs are never known: there even that does not name one file.
pub(in crate::discovery::scan) fn known_plain_files(
    io: &mut impl ScanIo,
    view: &ProcessView,
    groups: &[(ObjectKey, Vec<&MapEntry>)],
    hooks: &HookRegistry,
    budget: &mut CaptureWorkBudget,
) -> BTreeMap<ObjectKey, ExaminedObject> {
    if !budget.knows_plain_files() {
        return BTreeMap::new();
    }
    let range = |entry: &&MapEntry| (entry.start, entry.end);
    let mut files = |ranges: &[(u64, u64)], budget: &mut CaptureWorkBudget| match budget
        .spend(ranges.len() as u64)
    {
        Ok(()) => io.mapped_files(view, ranges, budget),
        Err(_) => vec![None; ranges.len()],
    };
    // Every group holds the mapping that made it one.
    let first: Vec<_> = groups.iter().map(|(_, group)| range(&group[0])).collect();
    let first = files(&first, budget);
    let mut known = BTreeMap::new();
    // The other mappings of the files that need each one asked.
    let mut others = Vec::new();
    for ((key, group), file) in groups.iter().zip(first) {
        let Some((identity, pin, _fd_dev)) = file else {
            continue;
        };
        // The birth comes from the mapped file's identity, as the store
        // leg's open file names it: the same file meets itself here.
        let inspected = InspectedFileKey {
            device: key.device,
            inode: key.inode,
            stamp: Stamp::of_identity(identity, pin),
        };
        let Some(facts) = budget.plain_file_facts_for(&inspected) else {
            continue;
        };
        if facts
            .exports
            .iter()
            .any(|(name, _)| hooks.abi(name).is_some())
        {
            continue;
        }
        let by_key = facts.plain == Plain::ByKey;
        if !by_key {
            others.extend(group[1..].iter().map(|entry| (*key, range(entry), file)));
        }
        known.insert(
            *key,
            ExaminedObject {
                key: *key,
                identity,
                key_is_identity: by_key,
            },
        );
    }
    if !others.is_empty() {
        let ranges: Vec<_> = others.iter().map(|(_, range, _)| *range).collect();
        for ((key, _, expected), file) in others.iter().zip(files(&ranges, budget)) {
            if file != *expected {
                known.remove(key);
            }
        }
    }
    known
}

/// Remembers a file that the scan opened, proved to be the mapped one, read
/// whole and found to hold no hooked export. A file whose symbols were not all
/// readable, or that changed so lately that its next change could go unseen, is
/// opened again next time.
pub(in crate::discovery::scan) fn note_plain_file(
    file: &File,
    key: ObjectKey,
    held: &MappedFile,
    facts: &ElfExportFacts,
    guarded: GuardOutcome,
    budget: &mut CaptureWorkBudget,
) {
    let plain = plain_rule(key, held);
    if plain != Plain::No
        && !facts.witness_fault
        && matches!(guarded, GuardOutcome::Proven)
        && let Ok(pin) = pin_of(file)
        && pin.is_settled(crate::clock::system_now())
        && let Ok(inspected) = InspectedFileKey::for_open_file(file, key.device, key.inode, pin)
    {
        budget.note_plain_file(&inspected, plain);
    }
}

/// A squashfs or EROFS image brings its own inode numbers and change times, so
/// another image on the same device can repeat both for another file.
const IMAGE_FILESYSTEMS: [u64; 2] = [0x7371_7368, 0xe0f5_e1e2];

/// How a later scan could recognise the file, if at all.
pub(in crate::discovery::scan) fn plain_rule(key: ObjectKey, held: &MappedFile) -> Plain {
    if held
        .fs_magic
        .is_some_and(|magic| IMAGE_FILESYSTEMS.contains(&magic))
    {
        Plain::No
    } else if held.key_is_identity(key) {
        Plain::ByKey
    } else if held.fs_magic == Some(scopekit_identity::file::allowlist::BTRFS_SUPER_MAGIC) {
        Plain::ByEveryRange
    } else {
        Plain::No
    }
}
