// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov
// ---- `--module` and `--exclude-module` hold for learned files too ----

/// A system capture with this selection, and a provider `full.so` that a
/// program opens while it runs.
fn selecting(modules: &[&Path], excludes: &[&Path]) -> LearnedLoad {
    let mut load = LearnedLoad::new(|_| false);
    load.engine.inputs.module_hints = modules.iter().map(|path| path.into()).collect();
    let excludes = excludes.iter().map(|path| path.into()).collect();
    load.engine.budget.set_excludes(excludes);
    load
}

fn assert_left_out(load: &mut LearnedLoad, case: &str) {
    load.engine.apply_learned_staging(&mut load.session);
    assert_eq!(load.engine.learned_staged_files_for_test(), 0, "{case}");
    assert!(load.hooks().is_empty(), "{case}");
    load.engine.shutdown_file_learning();
    load.engine.publish_terminal_learned_records();
    assert!(load.engine.publish.discovery().modules.is_empty(), "{case}");
    let gaps = &load.engine.publish.counters.object_skips;
    assert!(gaps.is_empty(), "{case}: {gaps:?}");
}

#[test]
fn a_learned_file_that_module_does_not_name_is_left_out() {
    let mut load = selecting(&[Path::new("/opt/another-provider.so")], &[]);
    let library = load.library.clone();
    load.file_learned(&library, 1_000_000_000);
    assert_left_out(&mut load, "--module names another file");
}

#[test]
fn an_excluded_learned_file_is_left_out() {
    let by_name = selecting(&[], &[Path::new("full.so")]);
    let mut by_path = selecting(&[], &[]);
    by_path.engine.budget.set_excludes(vec![by_path.library.clone()]);
    for (mut load, case) in [(by_name, "file name"), (by_path, "path")] {
        let library = load.library.clone();
        load.file_learned(&library, 1_000_000_000);
        assert_left_out(&mut load, case);
        // The exclusion was used, so it did not "match nothing".
        load.engine.project_capture_facts();
        let unmatched = &load.engine.publish.discovery().unmatched_excludes;
        assert!(unmatched.is_empty(), "{case}: {unmatched:?}");
    }
}

#[test]
fn an_exclusion_that_no_learned_file_matches_is_named() {
    let mut load = selecting(&[], &[Path::new("another.so")]);
    let library = load.library.clone();
    load.file_learned(&library, 1_000_000_000);
    load.engine.apply_learned_staging(&mut load.session);
    load.engine.shutdown_file_learning();
    load.engine.publish_terminal_learned_records();
    let unmatched = &load.engine.publish.discovery().unmatched_excludes;
    assert_eq!(unmatched, &["another.so"]);
}

/// The program opens the file under another name than the operator gave.
#[test]
fn a_learned_file_is_compared_as_a_file_and_not_by_its_path() {
    for hard in [false, true] {
        let mut load = selecting(&[], &[]);
        let other = load.library.with_file_name("other-name.so");
        if hard {
            std::fs::hard_link(&load.library, &other).unwrap();
        } else {
            std::os::unix::fs::symlink(&load.library, &other).unwrap();
        }
        load.engine.budget.set_excludes(vec![other.clone()]);
        let library = load.library.clone();
        load.file_learned(&library, 1_000_000_000);
        assert_left_out(&mut load, "excluded by its other name");

        let mut load = selecting(&[], &[]);
        let other = load.library.with_file_name("other-name.so");
        std::fs::hard_link(&load.library, &other).unwrap();
        load.engine.inputs.module_hints = vec![load.library.clone()];
        load.file_learned(&other, 1_000_000_000);
        assert_eq!(load.engine.learned_staged_files_for_test(), 1);
    }
}

/// The full list of learned files is a gap only for a file that is wanted.
#[test]
fn an_excluded_learned_file_is_no_gap_when_the_list_is_full() {
    for excluded in [false, true] {
        let mut load = selecting(&[], &[]);
        let library = load.library.clone();
        if excluded {
            load.engine.budget.set_excludes(vec![library.clone()]);
        }
        let device = Device { major: 0, minor: 0 };
        for inode in 0..crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP as u64 {
            let note = render::FirstLoadedBy {
                exe: None,
                exe_unknown_reason: None,
                pre_attach_loads: 1,
            };
            load.engine.learn.learned_notes.insert(ObjectKey { device, inode }, note);
        }
        load.file_learned(&library, 1_000_000_000);
        assert_eq!(load.engine.learned_staged_files_for_test(), 0);
        let gaps = load.engine.publish.counters.object_skips.len();
        assert_eq!(gaps == 0, excluded, "{gaps} gaps");
    }
}

/// `--module A --prearm-module B`: B is observed, with its loader and its
/// table. An exclusion holds for it all the same.
#[test]
fn a_learned_file_that_was_named_for_prearming_stays() {
    for excluded in [false, true] {
        let mut load = selecting(&[Path::new("/opt/another-provider.so")], &[]);
        let library = load.library.clone();
        if excluded {
            load.engine.budget.set_excludes(vec![library.clone()]);
        }
        let filer = load.engine.handles.filer();
        let pinning = crate::discovery::identity::pin_prearm_objects_in_views_with_budget_and_filing(
            std::slice::from_ref(&library),
            &[],
            None,
            0,
            0,
            &mut load.engine.budget,
            Filing::Acquire(filer, DeferredReason::Trusted),
        )
        .unwrap();
        load.engine.inputs.prearm_input = Some(PrearmInput {
            pins: pinning.pins,
            inputs: pinning.inputs,
        });
        load.file_learned(&library, 1_000_000_000);
        assert_eq!(load.engine.learn.learned_notes.len(), usize::from(!excluded));
        let owed = load.engine.learn.table_scans_asked().len();
        assert_eq!(owed, usize::from(!excluded));
    }
}
