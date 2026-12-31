// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov

    // The kernel answers late: two views were given an identity each before it
    // said that they are one file. Neither identity moves any more, and the
    // reports go on to say that a call can be counted at both.

    /// So much later that the kernel is asked again.
    fn the_kernel_can_be_asked_again() {
        crate::clock::posed::advance(std::time::Duration::from_secs(6));
    }

    fn identities(pinned: &PinnedObjects) -> BTreeSet<KernelFileIdentity> {
        let ids = pinned.pinned().map(|it| it.id);
        ids.map(|id| pinned.identity(id).unwrap()).collect()
    }

    /// The identity of the object that has a name under `key`.
    fn identity_under(pinned: &PinnedObjects, key: ObjectKey) -> KernelFileIdentity {
        let (_, id) = pinned.raw_to_id.iter().find(|(raw, _)| raw.key == key).unwrap();
        pinned.identity(*id).unwrap()
    }

    fn row_answer_comes_late(row: &TableRow, dir: &tempfile::TempDir, first: First, when: When) {
        let at = cell_name(row, first, when);
        let _clock = crate::clock::posed::pose();
        let mut pinned = stage_overlay_pair(dir, first, &at);
        let mut known = Vec::new();
        let answer = || {
            the_kernel_can_be_asked_again();
            with_seen_script(ScriptedAnswer::OneFile);
        };
        let looks = match when {
            When::Still => panic!("{at}: timed row"),
            When::Before => 0,
            When::Between => 1,
            When::After => 2,
        };
        for _ in 0..looks {
            look(&mut pinned, &mut known, row.before, &at);
        }
        answer();
        // An answer in time makes one object, a late one leaves both.
        let want = if looks == 0 { 1 } else { row.after };
        look(&mut pinned, &mut known, want, &at);
        look(&mut pinned, &mut known, want, &at);
        // The first container changes its copy: the other view stays what it was.
        let (name, key, mount) = match first {
            First::A => ("a.so", copy_key(102), 102),
            First::B => ("b.so", copy_key(104), 104),
        };
        copy_up(&mut pinned, dir, name, key, mount, "cccccccc", &at);
        look(&mut pinned, &mut known, want + 1, &at);
        assert_eq!(known.len(), want + 1, "{at}: the files plus the copy");
    }

    fn row_answer_fails_for_a_moment(row: &TableRow, dir: &tempfile::TempDir, first: First, when: When) {
        let at = cell_name(row, first, when);
        // No time passes: the second question comes at once.
        let _clock = crate::clock::posed::pose();
        let mut pinned = stage_overlay_pair(dir, first, &at);
        let mut known = Vec::new();
        look(&mut pinned, &mut known, row.before, &at);
        look(&mut pinned, &mut known, row.after, &at);
        assert_eq!(known.len(), 1, "{at}");
        quiet(&mut pinned, &at);
    }

    /// Whoever reads the identity of a file that no pass compared yet, gets the one
    /// of the known file: with any other one it would stay two files for good.
    fn row_identity_read_before_comparison(
        row: &TableRow,
        dir: &tempfile::TempDir,
        first: First,
        when: When,
    ) {
        let at = cell_name(row, first, when);
        let mut keys = [overlay(102), overlay(104)];
        if first == First::B {
            keys.reverse();
        }
        for one_is_compared in [true, false] {
            let at = format!("{at} one_is_compared={one_is_compared}");
            let_kernel_say_for_test(row.answer);
            let mut pinned = two_real_files(dir, [keys[0]]);
            let mut known = Vec::new();
            if one_is_compared {
                look(&mut pinned, &mut known, row.before, &at);
            }
            assert!(pinned.absorb(two_real_files(dir, [keys[1]])).is_empty());
            own_all_raws(&mut pinned);
            let ids: Vec<_> = pinned.pinned().map(|it| it.id).collect();
            let read: BTreeSet<_> = ids.iter().map(|id| pinned.owned_timing_key(*id)).collect();
            assert_eq!((ids.len(), read.len()), (2, 1), "{at}: {read:?}");
            look(&mut pinned, &mut known, row.after, &at);
            assert_eq!(known.len(), 1, "{at}");
            quiet(&mut pinned, &at);
        }
    }

    /// The kernel is not asked for ever, and what fails for good is asked once.
    #[test]
    fn a_question_is_repeated_at_once_only_while_that_can_help() {
        use super::one_kernel_file::TRIES;
        for (answer, questions, objects) in [
            (ScriptedAnswer::OneFileAfterFailures(TRIES - 1), TRIES, 1),
            (ScriptedAnswer::OneFileAfterFailures(TRIES), TRIES, 2),
            (ScriptedAnswer::Unavailable(SHA), 1, 2),
        ] {
            let _clock = crate::clock::posed::pose();
            let_kernel_say_for_test(answer);
            let dir = tempfile::tempdir().unwrap();
            let mut pinned = two_real_files(&dir, [overlay(102), overlay(104)]);
            let (_, rows) = fold_same_kernel_files(&mut pinned);
            assert_eq!(kernel_questions_for_test(), questions, "{answer:?}");
            assert_eq!(pinned.pinned().count(), objects, "{answer:?}");
            assert_eq!(rows.len(), objects - 1, "{answer:?}: {rows:?}");
        }
    }

    /// The first question failed because one of them was changed. A hook on it would
    /// prove nothing now, so the next question only looks at it.
    #[test]
    fn a_file_that_changed_between_two_questions_is_only_looked_at() {
        let _clock = crate::clock::posed::pose();
        let_kernel_say_for_test(ScriptedAnswer::OneFileAfterFailures(1));
        let dir = tempfile::tempdir().unwrap();
        let mut pinned = two_real_files(&dir, [overlay(102), overlay(104)]);
        let_file_be_touched_at_failure_for_test(&dir.path().join("104.so"));
        let (_, rows) = fold_same_kernel_files(&mut pinned);
        assert_eq!(kernel_questions_for_test(), 2);
        assert!(rows.is_empty(), "{rows:?}");
        assert_eq!(pinned.pinned().count(), 1);
    }

    /// Two files had no answer a moment ago. A third one that comes now is asked
    /// about: its identity is given out in this pass and stays.
    #[test]
    fn a_new_file_does_not_inherit_a_failure_from_before() {
        let _clock = crate::clock::posed::pose();
        let_kernel_say_for_test(ScriptedAnswer::Unavailable(SHA));
        let dir = tempfile::tempdir().unwrap();
        let mut all = two_real_files(&dir, [overlay(102), overlay(104)]);
        fold_newly_opened(&mut all);
        let first = identity_under(&all, overlay(102));
        with_seen_script(ScriptedAnswer::OneFile);
        let mut third = two_real_files(&dir, [overlay(106)]);
        fold_newly_opened(&mut third);
        assert_eq!(identity_under(&third, overlay(106)), first);
    }

    /// The doubt is told in each pass, before the answer and after it: both
    /// views have hooks, and a call shows at both.
    #[test]
    fn a_late_answer_leaves_two_files_and_says_so_in_every_pass() {
        let _clock = crate::clock::posed::pose();
        let_kernel_say_for_test(ScriptedAnswer::Unavailable(SHA));
        let dir = tempfile::tempdir().unwrap();
        let keys = [overlay(102), overlay(104)];
        let mut all = two_real_files(&dir, keys);
        assert_eq!(fold_newly_opened(&mut all).1.len(), 1);
        let before = keys.map(|key| identity_under(&all, key));
        assert_ne!(before[0], before[1]);
        the_kernel_can_be_asked_again();
        with_seen_script(ScriptedAnswer::OneFile);
        for order in [[0, 1], [1, 0], [0, 1]] {
            let mut pass = two_real_files(&dir, order.map(|at| keys[at]));
            let (folded, rows) = fold_newly_opened(&mut pass);
            assert_eq!((folded, rows.len(), pass.pinned().count()), (0, 1, 2), "{rows:?}");
            assert_eq!(
                crate::render::capture_skipped_out(&rows[0]).reason,
                crate::report_reasons::SAME_FILE_FOUND_LATE,
                "{rows:?}"
            );
            // Which two they are is said to who looks for the cause.
            let path = pass.pinned().next().unwrap().path;
            assert_eq!(rows[0].subject, path);
            assert!(rows[0].reason.contains(path), "{rows:?}");
            assert_eq!(keys.map(|key| identity_under(&pass, key)), before);
        }
        // A third container comes: its view is the file that was known first.
        let mut third = two_real_files(&dir, [overlay(106)]);
        assert_eq!(fold_newly_opened(&mut third).0, 0);
        assert_eq!(identity_under(&third, overlay(106)), before[0]);
    }

    /// The kernel is not asked in each pass about two files whose identities
    /// are given out: the answer could change nothing.
    #[test]
    fn a_late_answer_is_asked_for_once() {
        let _clock = crate::clock::posed::pose();
        let_kernel_say_for_test(ScriptedAnswer::Unavailable(SHA));
        let dir = tempfile::tempdir().unwrap();
        let keys = [overlay(102), overlay(104)];
        let mut all = two_real_files(&dir, keys);
        fold_newly_opened(&mut all);
        the_kernel_can_be_asked_again();
        with_seen_script(ScriptedAnswer::OneFile);
        fold_newly_opened(&mut all);
        let asked = kernel_questions_for_test();
        for _ in 0..3 {
            fold_newly_opened(&mut all);
            fold_newly_opened(&mut two_real_files(&dir, keys));
        }
        assert_eq!(kernel_questions_for_test(), asked);
    }

    /// Two sets of pins with one list of known files, as in the product: A saw
    /// only the first view, B only the second one, and then both see both.
    #[test]
    fn two_sets_that_know_one_view_each_agree_when_both_see_both() {
        for (answer, files) in [(ScriptedAnswer::OneFile, 1), (ScriptedAnswer::Unavailable(SHA), 2)] {
            let _clock = crate::clock::posed::pose();
            let_kernel_say_for_test(answer);
            let dir = tempfile::tempdir().unwrap();
            let keys = [overlay(102), overlay(104)];
            let mut a = two_real_files(&dir, [keys[0]]);
            fold_same_kernel_files(&mut a);
            let of_a = identity_under(&a, keys[0]);
            let mut b = two_real_files(&dir, [keys[1]]);
            fold_same_kernel_files(&mut b);
            let of_b = identity_under(&b, keys[1]);
            assert_eq!(BTreeSet::from([of_a, of_b]).len(), files, "{answer:?}");

            the_kernel_can_be_asked_again();
            with_seen_script(ScriptedAnswer::OneFile);
            assert!(a.absorb(two_real_files(&dir, [keys[1]])).is_empty());
            assert!(b.absorb(two_real_files(&dir, [keys[0]])).is_empty());
            for set in [&mut a, &mut b] {
                own_all_raws(set);
                fold_same_kernel_files(set);
                assert_eq!(identities(set), BTreeSet::from([of_a, of_b]), "{answer:?}");
                assert_eq!(identity_under(set, keys[0]), of_a, "{answer:?}");
                assert_eq!(identity_under(set, keys[1]), of_b, "{answer:?}");
            }
        }
    }

    /// Whoever compares two files outside of a pass does not move them either.
    #[test]
    fn a_comparison_of_two_known_files_moves_no_name() {
        let _clock = crate::clock::posed::pose();
        let_kernel_say_for_test(ScriptedAnswer::Unavailable(SHA));
        let dir = tempfile::tempdir().unwrap();
        let keys = [overlay(102), overlay(104)];
        let mut all = two_real_files(&dir, keys);
        fold_newly_opened(&mut all);
        let before = keys.map(|key| identity_under(&all, key));
        the_kernel_can_be_asked_again();
        with_seen_script(ScriptedAnswer::OneFile);
        let both: Vec<_> = all.by_id.values().cloned().collect();
        assert_eq!(Relation::between(&both[0], &both[1]), Relation::PerhapsApart);
        assert_eq!(Relation::between(&both[1], &both[0]), Relation::PerhapsApart);
        // The first container changes its copy, and its name goes.
        change(&dir, keys[0]);
        let mut pass = two_real_files(&dir, [keys[1]]);
        fold_newly_opened(&mut pass);
        assert_eq!(identity_under(&pass, keys[1]), before[1]);
    }

    /// Of a new view and two files that were known apart the first known one wins,
    /// whichever of the three was changed since it was opened.
    #[test]
    fn a_new_view_never_takes_over_a_known_file() {
        let new = overlay(102);
        let keys = [overlay(104), overlay(106)];
        for changed in [None, Some(new), Some(keys[0]), Some(keys[1])] {
            let _clock = crate::clock::posed::pose();
            let_kernel_say_for_test(ScriptedAnswer::Unavailable(SHA));
            let dir = tempfile::tempdir().unwrap();
            let mut known = two_real_files(&dir, keys);
            fold_newly_opened(&mut known);
            let before = keys.map(|key| identity_under(&known, key));
            the_kernel_can_be_asked_again();
            with_seen_script(ScriptedAnswer::OneFile);
            let_files_count_as_changed_for_test(changed);
            let mut pass = two_real_files(&dir, [new]);
            fold_newly_opened(&mut pass);
            assert_eq!(identity_under(&pass, new), before[0], "{changed:?}");
            fold_newly_opened(&mut known);
            let after = keys.map(|key| identity_under(&known, key));
            assert_eq!(after, before, "{changed:?}");
        }
    }

    /// An identity that was read before the files of a pass were compared is
    /// given out, too.
    #[test]
    fn an_identity_read_before_the_comparison_stays() {
        let_kernel_say_for_test(ScriptedAnswer::OneFile);
        let dir = tempfile::tempdir().unwrap();
        let keys = [overlay(102), overlay(104)];
        let mut known = two_real_files(&dir, [keys[0]]);
        fold_newly_opened(&mut known);
        let first = identity_under(&known, keys[0]);
        // The same path opened again is the known file at once.
        let again = two_real_files(&dir, [keys[0]]);
        assert_eq!(identity_under(&again, keys[0]), first);
        // Another path is compared when it is read.
        let mut pass = two_real_files(&dir, [keys[1]]);
        let copy = pass.clone();
        let read = identity_under(&pass, keys[1]);
        let (_, rows) = fold_newly_opened(&mut pass);
        assert_eq!(identity_under(&pass, keys[1]), read);
        assert_eq!(identity_under(&copy, keys[1]), read);
        assert_eq!(read, first);
        assert!(rows.is_empty(), "{rows:?}");
    }

    /// A file whose identity was read is the known one when its first comparison
    /// comes, also where the other view is the lesser of the two.
    #[test]
    fn a_file_with_an_identity_is_the_known_one_in_its_first_comparison() {
        for known in [overlay(102), overlay(104)] {
            let_kernel_say_for_test(ScriptedAnswer::OneFile);
            let dir = tempfile::tempdir().unwrap();
            let mut pinned = two_real_files(&dir, [overlay(102), overlay(104)]);
            let read = identity_under(&pinned, known);
            let (folded, rows) = fold_same_kernel_files(&mut pinned);
            assert_eq!((folded, rows.len()), (1, 0), "{known:?}: {rows:?}");
            assert_eq!(identities(&pinned), BTreeSet::from([read]), "{known:?}");
        }
    }

    /// A copy of the pins that was made before the files were compared gets the
    /// identity that the comparison found, without a comparison of its own.
    #[test]
    fn a_copy_made_before_the_comparison_has_the_same_identity() {
        let_kernel_say_for_test(ScriptedAnswer::OneFile);
        let dir = tempfile::tempdir().unwrap();
        let keys = [overlay(104), overlay(102)];
        let mut pinned = two_real_files(&dir, keys);
        let copy = pinned.clone();
        assert_eq!(fold_same_kernel_files(&mut pinned).0, 1);
        assert_eq!(identities(&copy), identities(&pinned));
    }
