// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov

/// R82: a file remembered by device and inode number after nobody holds
/// it open. A pin-refused file settles, then its numbers return with a
/// new file of the same stamp: a load for the new file tallies again
/// instead of dropping as covered. The birth travels inside the stamp.
#[test]
fn a_load_for_a_new_file_under_a_settled_stamp_tallies_again() {
    let dir = tempfile::tempdir().unwrap();
    let bogus = dir.path().join("libbogus.so");
    std::fs::write(&bogus, b"not an ELF provider at all").unwrap();
    let file = std::fs::File::open(&bogus).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    let Some(first) = file.metadata().unwrap().created().ok() else {
        eprintln!("this file system tells no birth; nothing to tell apart");
        return;
    };
    let later = first + std::time::Duration::from_secs(1);
    let new = scopekit_identity::Stamp::joined(stamp.dev(), stamp.pin(), Some(later));
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    tx.send(crate::fanotify::LearnMsg::Load { stamp, pid: 4242 })
        .unwrap();
    tx.send(crate::fanotify::LearnMsg::Candidate(
        learned_candidate(file, stamp, &bogus),
    ))
    .unwrap();
    let _drain_alive = &tx;
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.set_learned_rx_for_test(rx);
    engine.service_learned_files();
    assert!(
        engine
            .learn
            .learned_settled
            .contains_key(&stamp.numbers().into()),
        "the refused identity settles"
    );
    assert!(
        !engine.learn.learned_load_tally.contains_key(&stamp.numbers()),
        "the tally drops with the refusal"
    );
    tx.send(crate::fanotify::LearnMsg::Load { stamp: new, pid: 4343 })
        .unwrap();
    engine.service_learned_files();
    assert_eq!(
        engine.learn.learned_load_tally.get(&new.numbers()),
        Some(&std::collections::BTreeSet::from([4343])),
        "a load for the new birth tallies instead of dropping as covered"
    );
}

/// R82: loads for two births under one number tally separately, so a
/// staging counts its own file's opens.
#[test]
fn loads_for_two_births_under_one_number_tally_separately() {
    let dir = tempfile::tempdir().unwrap();
    let bogus = dir.path().join("libbogus.so");
    std::fs::write(&bogus, b"not an ELF provider at all").unwrap();
    let file = std::fs::File::open(&bogus).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    let Some(first) = file.metadata().unwrap().created().ok() else {
        eprintln!("this file system tells no birth; nothing to tell apart");
        return;
    };
    drop(file);
    let later = first + std::time::Duration::from_secs(1);
    let new = scopekit_identity::Stamp::joined(stamp.dev(), stamp.pin(), Some(later));
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    tx.send(crate::fanotify::LearnMsg::Load { stamp, pid: 4242 })
        .unwrap();
    tx.send(crate::fanotify::LearnMsg::Load { stamp: new, pid: 4343 })
        .unwrap();
    let _drain_alive = &tx;
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.set_learned_rx_for_test(rx);
    engine.service_learned_files();
    assert_eq!(
        engine.learn.learned_load_tally.get(&stamp.numbers()),
        Some(&std::collections::BTreeSet::from([4242])),
        "the first birth keeps its own tally"
    );
    assert_eq!(
        engine.learn.learned_load_tally.get(&new.numbers()),
        Some(&std::collections::BTreeSet::from([4343])),
        "the second birth tallies separately"
    );
}
