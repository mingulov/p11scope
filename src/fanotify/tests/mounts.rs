//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Fanotify learn-drain tests (mounts).
use super::*;
use scopekit_procfs::mountinfo::MountIdDev;

/// The table reader's outcomes are exact: a whole table parses
/// complete, a cap that lands mid-line keeps only complete lines
/// and truncates, and an empty or pseudo-only table falls back to
/// `/` blind. (Unprivileged: fixtures.)
#[test]
fn learn_mount_table_reader_outcomes_are_exact() {
    let dir = tempfile::tempdir().unwrap();
    let table = dir.path().join("mountinfo");
    let lines = [
        "51 23 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n",
        "68 23 8:2 / /data rw,relatime - ext4 /dev/sda2 rw\n",
        "70 23 0:40 / /run rw,relatime - tmpfs tmpfs rw\n",
    ];
    let text: String = lines.concat();
    std::fs::write(&table, &text).unwrap();
    let all = || {
        vec![
            visible_mount("/", 51, 8, 1),
            visible_mount("/data", 68, 8, 2),
            visible_mount("/run", 70, 0, 40),
        ]
    };
    // The whole table, and the exact-cap boundary, complete.
    for cap in [1024 * 1024, text.len()] {
        assert_eq!(
            super::read_mount_table(&table, cap, &mut || true),
            super::MountTableRead {
                mounts: all(),
                outcome: super::MountTableOutcome::Complete,
            },
            "cap {cap} reads the whole table"
        );
    }
    // A cap landing mid-line keeps only complete lines.
    let cap = lines[0].len() + 10;
    assert_eq!(
        super::read_mount_table(&table, cap, &mut || true),
        super::MountTableRead {
            mounts: vec![visible_mount("/", 51, 8, 1)],
            outcome: super::MountTableOutcome::Truncated,
        },
        "a mid-line cap keeps the complete prefix"
    );
    // An empty table proves no mounts: blind `/`, gap owed.
    let empty = dir.path().join("empty");
    std::fs::write(&empty, "").unwrap();
    assert_eq!(
        super::read_mount_table(&empty, 1024 * 1024, &mut || true),
        super::MountTableRead {
            mounts: vec![super::MountToMark {
                point: std::path::PathBuf::from("/"),
                identity: None,
            }],
            outcome: super::MountTableOutcome::Unreadable,
        },
        "an empty table falls back blind"
    );
    // A pseudo-only table parses to zero mounts: same fallback.
    let pseudo = dir.path().join("pseudo");
    std::fs::write(&pseudo, "51 23 0:44 / /proc rw - proc proc rw\n").unwrap();
    let read = super::read_mount_table(&pseudo, 1024 * 1024, &mut || true);
    assert_eq!(read.outcome, super::MountTableOutcome::Unreadable);
    assert_eq!(read.mounts.len(), 1);
    assert_eq!(read.mounts[0].point.as_os_str(), "/");
}
/// Table-read charging is exact and refusals truncate: a missing
/// table is unreadable, and a budget that covers the open but no
/// read truncates with nothing parsed. The complete small read
/// costs exactly its open, its data-plus-EOF reads and no row
/// charge. (Unprivileged: fixtures.)
#[test]
fn learn_mount_table_refusal_truncates() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("absent");
    assert_eq!(
        super::read_mount_table(&missing, 1024 * 1024, &mut || true),
        super::MountTableRead {
            mounts: vec![super::MountToMark {
                point: std::path::PathBuf::from("/"),
                identity: None,
            }],
            outcome: super::MountTableOutcome::Unreadable,
        },
        "a missing table falls back blind"
    );
    let table = dir.path().join("mountinfo");
    std::fs::write(&table, "51 23 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n").unwrap();
    // Two credits open the file; the first chunk read refuses.
    let mut calls = 0;
    let mut budget = 2;
    let read = super::read_mount_table(&table, 1024 * 1024, &mut || {
        calls += 1;
        if budget == 0 {
            false
        } else {
            budget -= 1;
            true
        }
    });
    assert_eq!(read.outcome, super::MountTableOutcome::Truncated);
    assert_eq!(read.mounts.len(), 1, "nothing parsed, so `/` stands in");
    assert_eq!(calls, 3, "the open plus the refused read");
    // The same table with room completes for exactly 4 credits.
    let mut calls = 0;
    let read = super::read_mount_table(&table, 1024 * 1024, &mut || {
        calls += 1;
        true
    });
    assert_eq!(read.outcome, super::MountTableOutcome::Complete);
    assert_eq!(calls, 4, "the open, one data read and the EOF read");
}
/// A mark pass spends one credit per mount and resumes across
/// passes: with 10 mounts and 4 credits, three passes attempt
/// exactly 4, 4 and 2 mounts in rotation order, retained mounts
/// re-cover for free, and the last pass resets the cursor.
/// (Unprivileged: constructed mounts, injected marks.)
#[test]
fn learn_mark_pass_charges_and_resumes() {
    let visible: Vec<super::MountToMark> = (0..10)
        .map(|n| visible_mount(&format!("/mnt/m{n}"), 51 + n as u64, 8, 1))
        .collect();
    let run = |previously: &std::collections::BTreeSet<MountIdDev>,
               resume: Option<&std::path::Path>| {
        let mut offered = Vec::new();
        let mut calls = 0;
        let mut remaining = 4;
        let outcome = super::evaluate_mark_coverage(
            previously,
            &visible,
            |point: &std::path::Path| {
                offered.push(point.to_path_buf());
                let id: u64 = point
                    .file_name()
                    .and_then(|name| name.to_str())
                    .and_then(|name| name.strip_prefix('m'))
                    .and_then(|id| id.parse().ok())
                    .expect("fixture points carry their mount id");
                marked(51 + id, 8, 1)
            },
            &mut || {
                calls += 1;
                if remaining == 0 {
                    false
                } else {
                    remaining -= 1;
                    true
                }
            },
            resume,
        );
        (outcome, calls, offered)
    };
    let point = |n: usize| std::path::PathBuf::from(format!("/mnt/m{n}"));
    let covered: std::collections::BTreeSet<MountIdDev> = std::collections::BTreeSet::new();
    let (first, calls, offered) = run(&covered, None);
    assert_eq!(calls, 5, "four grants plus the stop refusal");
    assert_eq!(
        offered,
        vec![point(0), point(1), point(2), point(3)],
        "the first pass offers the head in order"
    );
    assert_eq!(
        first,
        super::MarkPassOutcome {
            covered: (0..4u64).map(|n| mnt(51 + n, 8, 1)).collect(),
            uncovered: 6,
            attempted: 4,
            spent: true,
            resume_after: Some(point(3)),
            table_gap: false,
        }
    );
    let (second, calls, offered) = run(&first.covered, first.resume_after.as_deref());
    assert_eq!(
        calls, 5,
        "retained mounts re-cover for free; four grants plus the stop refusal"
    );
    assert_eq!(
        offered,
        vec![point(4), point(5), point(6), point(7)],
        "the second pass resumes after the cursor"
    );
    assert_eq!(
        second,
        super::MarkPassOutcome {
            covered: (0..8u64).map(|n| mnt(51 + n, 8, 1)).collect(),
            uncovered: 2,
            attempted: 4,
            spent: true,
            resume_after: Some(point(7)),
            table_gap: false,
        }
    );
    let (third, calls, offered) = run(&second.covered, second.resume_after.as_deref());
    assert_eq!(calls, 2, "eight retained mounts cost nothing");
    assert_eq!(offered, vec![point(8), point(9)], "the tail finishes");
    assert_eq!(
        third,
        super::MarkPassOutcome {
            covered: (0..10u64).map(|n| mnt(51 + n, 8, 1)).collect(),
            uncovered: 0,
            attempted: 2,
            spent: false,
            resume_after: None,
            table_gap: false,
        },
        "visiting every mount resets the rotation"
    );
}
/// Retained mounts re-cover without spending: with no credits at
/// all, a fully covered table still resolves with no gap and no
/// admission call. (Unprivileged: constructed mounts.)
#[test]
fn learn_mark_pass_retained_skips_spend_nothing() {
    let covered: std::collections::BTreeSet<MountIdDev> =
        [mnt(51, 8, 1), mnt(52, 8, 2)].into_iter().collect();
    let visible = vec![
        visible_mount("/", 51, 8, 1),
        visible_mount("/data", 52, 8, 2),
    ];
    let mut calls = 0;
    let outcome = super::evaluate_mark_coverage(
        &covered,
        &visible,
        |_| unresolved(),
        &mut || {
            calls += 1;
            false
        },
        None,
    );
    assert_eq!(calls, 0, "retained mounts never reach the budget");
    assert_eq!(
        outcome,
        super::MarkPassOutcome {
            covered,
            uncovered: 0,
            attempted: 0,
            spent: false,
            resume_after: None,
            table_gap: false,
        }
    );
}
/// A spent pass counts exactly: failed attempts plus the
/// unattempted remainder, with the cursor on the last offer.
/// (Unprivileged: constructed mounts, injected marks.)
#[test]
fn learn_mark_pass_counts_failed_and_refused() {
    let visible: Vec<super::MountToMark> = (0..6)
        .map(|n| visible_mount(&format!("/mnt/m{n}"), 51 + n as u64, 8, 1))
        .collect();
    let mut remaining = 3;
    let outcome = super::evaluate_mark_coverage(
        &std::collections::BTreeSet::new(),
        &visible,
        |point| {
            if point.as_os_str() == "/mnt/m1" {
                failed(52, 8, 1)
            } else {
                let id: u64 = point
                    .file_name()
                    .and_then(|name| name.to_str())
                    .and_then(|name| name.strip_prefix('m'))
                    .and_then(|id| id.parse().ok())
                    .expect("fixture points carry their mount id");
                marked(51 + id, 8, 1)
            }
        },
        &mut || {
            if remaining == 0 {
                false
            } else {
                remaining -= 1;
                true
            }
        },
        None,
    );
    assert_eq!(
        outcome,
        super::MarkPassOutcome {
            covered: [mnt(51, 8, 1), mnt(53, 8, 1)].into_iter().collect(),
            uncovered: 4,
            attempted: 3,
            spent: true,
            resume_after: Some(std::path::PathBuf::from("/mnt/m2")),
            table_gap: false,
        },
        "one failure plus three unattempted mounts"
    );
}
/// The rotation resumes after a failed cursor mount instead of
/// re-spending the next pass's budget on it: the failed mount
/// counts uncovered without an offer while the pass attempts what
/// follows. A stale cursor restarts the rotation from the head.
/// (Unprivileged: constructed mounts, injected marks.)
#[test]
fn learn_mark_pass_resumes_after_a_failed_cursor() {
    let visible = vec![
        visible_mount("/mnt/m0", 51, 8, 1),
        visible_mount("/mnt/m1", 52, 8, 1),
    ];
    fn mark(point: &std::path::Path) -> super::MarkOutcome {
        if point.as_os_str() == "/mnt/m0" {
            failed(51, 8, 1)
        } else {
            marked(52, 8, 1)
        }
    }
    let run = |previously: &std::collections::BTreeSet<MountIdDev>,
               resume: Option<&std::path::Path>| {
        let mut remaining = 1;
        super::evaluate_mark_coverage(
            previously,
            &visible,
            mark,
            &mut || {
                if remaining == 0 {
                    false
                } else {
                    remaining -= 1;
                    true
                }
            },
            resume,
        )
    };
    let empty = std::collections::BTreeSet::new();
    let first = run(&empty, None);
    assert_eq!(
        first,
        super::MarkPassOutcome {
            covered: std::collections::BTreeSet::new(),
            uncovered: 2,
            attempted: 1,
            spent: true,
            resume_after: Some(std::path::PathBuf::from("/mnt/m0")),
            table_gap: false,
        },
        "one failure plus one unattempted mount"
    );
    let second = run(&first.covered, first.resume_after.as_deref());
    assert_eq!(
        second,
        super::MarkPassOutcome {
            covered: [mnt(52, 8, 1)].into_iter().collect(),
            uncovered: 1,
            attempted: 1,
            spent: false,
            resume_after: None,
            table_gap: false,
        },
        "the failed cursor counts without an offer; the next mount attempts"
    );
    let stale = run(&second.covered, Some(std::path::Path::new("/mnt/gone")));
    assert_eq!(
        stale,
        super::MarkPassOutcome {
            covered: [mnt(52, 8, 1)].into_iter().collect(),
            uncovered: 1,
            attempted: 1,
            spent: false,
            resume_after: None,
            table_gap: false,
        },
        "a stale cursor restarts the rotation from the head"
    );
}
/// The production pass budget bounds a pathological table: 4100
/// mounts cost their 10-credit table read (open, 8 chunk reads)
/// plus one credit per mount, so exactly 4086 mount attempts fit
/// and the pass spends with the cursor on the last offer. A
/// 4086-mount table completes the rotation. (Unprivileged:
/// generated fixtures, injected marks.)
#[test]
fn learn_mark_pass_budget_bounds_a_pathological_table() {
    let lines = |count: u64| -> String {
        let mut text = String::new();
        for id in 51..51 + count {
            let mut line = format!("{id} 23 8:1 / /mnt/m{id} rw,relatime - ext4 /dev/sda1 rw");
            while line.len() < 99 {
                line.push(' ');
            }
            line.push('\n');
            assert_eq!(line.len(), 100);
            text.push_str(&line);
        }
        text
    };
    let dir = tempfile::tempdir().unwrap();
    let big = dir.path().join("big");
    std::fs::write(&big, lines(4100)).unwrap();
    let outcome = super::mark_visible_filesystems(
        &big,
        &std::collections::BTreeSet::new(),
        None,
        &mut super::pass_budget(),
        |_, _| marked(51, 8, 1),
    );
    assert_eq!(
        outcome,
        super::MarkPassOutcome {
            covered: [mnt(51, 8, 1)].into_iter().collect(),
            uncovered: 14,
            attempted: 4086,
            spent: true,
            resume_after: Some(std::path::PathBuf::from("/mnt/m4136")),
            table_gap: false,
        },
        "10 table credits leave exactly 4086 mount attempts"
    );
    let exact = dir.path().join("exact");
    std::fs::write(&exact, lines(4086)).unwrap();
    let outcome = super::mark_visible_filesystems(
        &exact,
        &std::collections::BTreeSet::new(),
        None,
        &mut super::pass_budget(),
        |_, _| marked(51, 8, 1),
    );
    assert!(!outcome.spent, "4086 mounts fit the allowance");
    assert_eq!(outcome.resume_after, None, "the rotation completes");
    assert_eq!(outcome.uncovered, 0);
    assert_eq!(outcome.attempted, 4086);
}
/// A large-but-under-cap table must not lose coverage across the
/// capability shed: 4100 mounts (410 KB, under the 1 MiB cap) with
/// a pre-shed slice, a shed (further marks fail EPERM), then a
/// resume. v0.7.1 (unlimited, pre-shed) keeps full coverage; the
/// resume must match it. The fixture mirrors the live shape: 4130
/// lines (4100 task mounts plus 30 pseudo base lines, all skipped),
/// 4100 mounts offered. (Unprivileged: generated fixture, the shed
/// is an injected EPERM mark.)
#[test]
fn learn_startup_shed_resume_keeps_full_coverage_like_v071() {
    let lines = |count: u64| -> String {
        let mut text = String::new();
        // Thirty pseudo base lines (all skipped, none an ancestor
        // of a task point so none hides a task mount).
        for n in 0..30u64 {
            text.push_str(&format!(
                "{} 23 0:44 / /pseudo{n} rw - proc proc rw\n",
                20000 + n
            ));
        }
        for id in 51..51 + count {
            let mut line = format!("{id} 23 8:1 / /mnt/m{id} rw,relatime - ext4 /dev/sda1 rw");
            while line.len() < 99 {
                line.push(' ');
            }
            line.push('\n');
            assert_eq!(line.len(), 100);
            text.push_str(&line);
        }
        text
    };
    // The mount id rides in the point name, so each mark resolves
    // to its own mount's identity (distinct filesystems).
    fn id_of(point: &std::path::Path) -> u64 {
        point
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix('m'))
            .and_then(|id| id.parse().ok())
            .expect("fixture points carry their mount id")
    }
    let dir = tempfile::tempdir().unwrap();
    let table = dir.path().join("mountinfo");
    let text = lines(4100);
    assert_eq!(text.lines().count(), 4130, "the live line shape");
    std::fs::write(&table, &text).unwrap();
    assert!(
        std::fs::metadata(&table).unwrap().len() < 1024 * 1024,
        "the 4100-mount table stays under the read cap"
    );
    // v0.7.1: one unbounded pre-shed pass offers every mount.
    let baseline = super::mark_visible_filesystems(
        &table,
        &std::collections::BTreeSet::new(),
        None,
        &mut || true,
        |point, _| marked(id_of(point), 8, 1),
    );
    assert_eq!(baseline.uncovered, 0, "v0.7.1 keeps full coverage");
    assert_eq!(baseline.covered.len(), 4100);
    assert!(!baseline.spent);
    assert_eq!(baseline.resume_after, None);
    assert!(!baseline.table_gap);
    // The startup arming resumes pre-shed to the same coverage.
    let driven =
        super::drive_startup_slices(&table, |point, _| marked(id_of(point), 8, 1), || false);
    assert_eq!(
        driven.outcome.covered, baseline.covered,
        "the resumed startup matches v0.7.1 coverage"
    );
    assert_eq!(driven.outcome.uncovered, 0);
    assert!(!driven.outcome.spent);
    assert_eq!(driven.outcome.resume_after, None);
    assert!(!driven.outcome.table_gap);
    assert_eq!(driven.outcome.attempted, 4100);
    assert_eq!(driven.slices, 2, "4086 + 14 across two charged slices");
    // Post-shed, new marks fail EPERM but retained coverage stays:
    // the periodic resume re-covers for free and owes no new gap.
    let post = super::mark_visible_filesystems(
        &table,
        &driven.outcome.covered,
        driven.outcome.resume_after.as_deref(),
        &mut super::pass_budget(),
        |point, _| failed(id_of(point), 8, 1),
    );
    assert_eq!(post.uncovered, 0, "retained coverage survives the shed");
    assert_eq!(post.covered.len(), 4100);
    assert!(!post.spent, "retained mounts spend nothing");
}
/// A dense but legal under-cap table completes the startup rotation:
/// 13,000 distinct mounts in 728,000 bytes (under the 1 MiB cap) are
/// all offered pre-shed, exactly like v0.7.1's unbounded pass — the
/// retained set caps at 8192 in both, so covered and uncovered match
/// too. Slice derivation: the table read costs 15 credits (open 2 +
/// 12 chunk reads + EOF), so slice 1 offers 4081 and slices 2-4 offer
/// 4096/4096/727 with no re-read. (Unprivileged: generated fixture.)
#[test]
fn learn_dense_under_cap_table_completes_startup_rotation() {
    let dir = tempfile::tempdir().unwrap();
    let table = dir.path().join("mountinfo");
    let mut text = String::new();
    for id in 51..13051u64 {
        let mut line = format!("{id} 23 8:1 / /m{id} rw,relatime - ext4 /dev/sda1 rw");
        assert!(line.len() < 55, "the line fits its 56-byte cell: {line:?}");
        while line.len() < 55 {
            line.push(' ');
        }
        line.push('\n');
        assert_eq!(line.len(), 56);
        text.push_str(&line);
    }
    assert_eq!(text.len(), 728_000, "13,000 lines of 56 bytes");
    assert!(
        text.len() < 1024 * 1024,
        "the dense table stays under the read cap"
    );
    std::fs::write(&table, &text).unwrap();
    fn id_of(point: &std::path::Path) -> u64 {
        point
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix('m'))
            .and_then(|id| id.parse().ok())
            .expect("fixture points carry their mount id")
    }
    // v0.7.1: one unbounded pre-shed pass offers every mount; the
    // retained set caps at 8192 there too.
    let baseline = super::mark_visible_filesystems(
        &table,
        &std::collections::BTreeSet::new(),
        None,
        &mut || true,
        |point, _| marked(id_of(point), 8, 1),
    );
    assert_eq!(baseline.attempted, 13_000);
    assert_eq!(baseline.covered.len(), 8192);
    assert_eq!(baseline.uncovered, 13_000 - 8192);
    assert!(!baseline.spent);
    assert_eq!(baseline.resume_after, None);
    assert!(!baseline.table_gap);
    // The resumed startup matches v0.7.1 exactly, in four slices.
    let driven =
        super::drive_startup_slices(&table, |point, _| marked(id_of(point), 8, 1), || false);
    assert_eq!(driven.slices, 4, "4081 + 4096 + 4096 + 727");
    assert_eq!(
        driven.outcome.covered, baseline.covered,
        "the resumed startup matches v0.7.1 coverage"
    );
    assert_eq!(driven.outcome.uncovered, 13_000 - 8192);
    assert!(!driven.outcome.spent, "the rotation wraps");
    assert_eq!(driven.outcome.resume_after, None);
    assert!(!driven.outcome.table_gap);
    assert_eq!(driven.outcome.attempted, 13_000);
}
/// The startup driver owes the table gap for an oversized table and
/// still completes its parsed prefix (three charged slices for the
/// 10485-mount prefix): the unseen remainder counts once, never
/// silent. (Unprivileged: generated 10485-line fixture, injected
/// marks.)
#[test]
fn learn_startup_drive_owes_table_gap_for_oversized() {
    let dir = tempfile::tempdir().unwrap();
    let table = dir.path().join("mountinfo");
    let mut text = String::new();
    for id in 51..10600u64 {
        let mut line = format!("{id} 23 8:1 / /mnt/m{id} rw,relatime - ext4 /dev/sda1 rw");
        while line.len() < 99 {
            line.push(' ');
        }
        line.push('\n');
        assert_eq!(line.len(), 100);
        text.push_str(&line);
    }
    assert!(text.len() > 1024 * 1024, "the fixture exceeds the read cap");
    std::fs::write(&table, &text).unwrap();
    fn id_of(point: &std::path::Path) -> u64 {
        point
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix('m'))
            .and_then(|id| id.parse().ok())
            .expect("fixture points carry their mount id")
    }
    let driven =
        super::drive_startup_slices(&table, |point, _| marked(id_of(point), 8, 1), || false);
    assert_eq!(driven.slices, 3, "10485 prefix in three charged slices");
    assert!(
        driven.outcome.table_gap,
        "the unseen remainder owes the gap"
    );
    assert!(!driven.outcome.spent, "the parsed prefix completes");
    assert_eq!(driven.outcome.resume_after, None);
    // The prefix holds 10485 mounts; the retained set caps at 8192,
    // the rest plus the table-gap unit count uncovered.
    assert_eq!(driven.outcome.covered.len(), 8192);
    assert_eq!(driven.outcome.uncovered, 10485 - 8192 + 1);
    assert_eq!(driven.outcome.attempted, 10485);
}
/// The production mark slice spends the finite pass allowance and
/// threads the cursor: a 4100-mount table attempts exactly 4086
/// with the cursor on the last offer, and the resume completes the
/// tail. Pins the allowance and the coverage cap (never raised).
/// (Unprivileged: generated fixture, injected marks.)
#[test]
fn learn_production_mark_slice_is_finite_and_exact() {
    assert_eq!(
        super::MARK_PASS_BUDGET,
        4096,
        "the pass allowance never moves"
    );
    assert_eq!(
        super::MARK_COVERAGE_CAP,
        8192,
        "the retained coverage cap never moves"
    );
    // The budget itself grants exactly the allowance, then refuses.
    let mut budget = super::pass_budget();
    for _ in 0..super::MARK_PASS_BUDGET {
        assert!(budget(), "the allowance grants");
    }
    assert!(!budget(), "the allowance refuses past 4096");
    // The shared production slice bounds the pathological table.
    let lines = |count: u64| -> String {
        let mut text = String::new();
        for id in 51..51 + count {
            let mut line = format!("{id} 23 8:1 / /mnt/m{id} rw,relatime - ext4 /dev/sda1 rw");
            while line.len() < 99 {
                line.push(' ');
            }
            line.push('\n');
            assert_eq!(line.len(), 100);
            text.push_str(&line);
        }
        text
    };
    fn id_of(point: &std::path::Path) -> u64 {
        point
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix('m'))
            .and_then(|id| id.parse().ok())
            .expect("fixture points carry their mount id")
    }
    let dir = tempfile::tempdir().unwrap();
    let big = dir.path().join("big");
    std::fs::write(&big, lines(4100)).unwrap();
    // Each mark resolves to its own mount's identity (distinct
    // filesystems), so the head retains and the tail completes.
    let first = super::production_mark_slice(
        &big,
        &std::collections::BTreeSet::new(),
        None,
        |point, _| marked(id_of(point), 8, 1),
    );
    assert_eq!(first.uncovered, 14);
    assert_eq!(first.attempted, 4086);
    assert!(first.spent);
    assert_eq!(
        first.resume_after,
        Some(std::path::PathBuf::from("/mnt/m4136")),
        "10 table credits leave exactly 4086 mount attempts"
    );
    assert_eq!(first.covered.len(), 4086, "the head marks distinctly");
    assert!(!first.table_gap);
    // The resume completes the tail through the same production
    // slice (the cursor is threaded, not reset).
    let second = super::production_mark_slice(
        &big,
        &first.covered,
        first.resume_after.as_deref(),
        |point, _| marked(id_of(point), 8, 1),
    );
    assert!(!second.spent, "the tail fits the second allowance");
    assert_eq!(second.resume_after, None);
    assert_eq!(second.attempted, 14);
    assert_eq!(second.uncovered, 0);
    assert_eq!(second.covered.len(), 4100, "head retained plus tail marked");
}
/// The startup driver threads the resume cursor across slices: a
/// head that failed (nothing retained) is not re-offered — the
/// next slice counts it uncovered without spending and attempts
/// what follows. Dropping the cursor re-spends the allowance on
/// the failed head and never reaches the tail within the limit.
/// (Unprivileged: constructed mounts, injected marks.)
#[test]
fn learn_startup_drive_threads_cursor_across_slices() {
    // Ten mounts, one credit each, but the driver spends the
    // production allowance (4096): to force several slices with a
    // small fixture, fail the head so nothing retains and the
    // rotation must advance by cursor alone. With the cursor, two
    // production slices still suffice for ten mounts; without it
    // the driver would re-offer the failed head forever. Instead
    // exercise the cursor directly through two production slices
    // with a tiny injected allowance, proving the threading the
    // driver relies on.
    let visible: Vec<super::MountToMark> = (0..6)
        .map(|n| visible_mount(&format!("/mnt/m{n}"), 51 + n as u64, 8, 1))
        .collect();
    // First slice: 3 credits, the head fails, the cursor advances.
    let mut remaining = 3;
    let first = super::evaluate_mark_coverage(
        &std::collections::BTreeSet::new(),
        &visible,
        |point| {
            if point.as_os_str() == "/mnt/m1" {
                failed(52, 8, 1)
            } else {
                let id: u64 = point
                    .file_name()
                    .and_then(|name| name.to_str())
                    .and_then(|name| name.strip_prefix('m'))
                    .and_then(|id| id.parse().ok())
                    .expect("fixture points carry their mount id");
                marked(51 + id, 8, 1)
            }
        },
        &mut || {
            if remaining == 0 {
                false
            } else {
                remaining -= 1;
                true
            }
        },
        None,
    );
    assert_eq!(first.attempted, 3);
    assert_eq!(
        first.resume_after,
        Some(std::path::PathBuf::from("/mnt/m2"))
    );
    assert!(first.spent);
    // Second slice resumes after the cursor: the failed head
    // counts without an offer, the tail attempts.
    let mut offered = Vec::new();
    let mut remaining = 3;
    let second = super::evaluate_mark_coverage(
        &first.covered,
        &visible,
        |point: &std::path::Path| {
            offered.push(point.to_path_buf());
            let id: u64 = point
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.strip_prefix('m'))
                .and_then(|id| id.parse().ok())
                .expect("fixture points carry their mount id");
            marked(51 + id, 8, 1)
        },
        &mut || {
            if remaining == 0 {
                false
            } else {
                remaining -= 1;
                true
            }
        },
        first.resume_after.as_deref(),
    );
    assert_eq!(
        offered,
        vec![
            std::path::PathBuf::from("/mnt/m3"),
            std::path::PathBuf::from("/mnt/m4"),
            std::path::PathBuf::from("/mnt/m5"),
        ],
        "the resume offers what follows the cursor, never the head again"
    );
    assert!(!second.spent);
    assert_eq!(second.resume_after, None);
    // The driver threads the same cursor across production slices:
    // a 4100-mount table whose head fails (nothing retained) still
    // completes in two slices — the second counts the failed head
    // without re-offering it and attempts the tail. A driver that
    // reset the cursor would re-spend its allowance on the failed
    // head, need all three slices, and never reach the tail.
    let lines = |count: u64| -> String {
        let mut text = String::new();
        for id in 51..51 + count {
            let mut line = format!("{id} 23 8:1 / /mnt/m{id} rw,relatime - ext4 /dev/sda1 rw");
            while line.len() < 99 {
                line.push(' ');
            }
            line.push('\n');
            assert_eq!(line.len(), 100);
            text.push_str(&line);
        }
        text
    };
    fn id_of(point: &std::path::Path) -> u64 {
        point
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix('m'))
            .and_then(|id| id.parse().ok())
            .expect("fixture points carry their mount id")
    }
    let dir = tempfile::tempdir().unwrap();
    let table = dir.path().join("mountinfo");
    std::fs::write(&table, lines(4100)).unwrap();
    // The head (first 4086) fails, the tail (last 14) succeeds.
    let driven = super::drive_startup_slices(
        &table,
        |point, _| {
            let id = id_of(point);
            if id <= 4136 {
                failed(id, 8, 1)
            } else {
                marked(id, 8, 1)
            }
        },
        || false,
    );
    assert_eq!(driven.slices, 2, "the resume skips the failed head");
    assert_eq!(driven.outcome.covered.len(), 14, "only the tail marks");
    assert_eq!(
        driven.outcome.uncovered, 4086,
        "the failed head counts once"
    );
    assert_eq!(driven.outcome.attempted, 4100);
    assert!(!driven.outcome.spent);
    assert_eq!(driven.outcome.resume_after, None);
}
/// The startup adoption preserves the driven cursor and gap: the
/// pending arming carries the final covered set, owes the gap
/// exactly when the final uncovered count is nonzero, and resumes
/// the first periodic exactly where the startup stopped. Dropping
/// either fails this test. (Unprivileged: dummy group fd.)
#[test]
fn learn_startup_adoption_preserves_cursor_and_gap() {
    let dummy = std::fs::File::open("/dev/null").unwrap();
    let group = std::os::fd::OwnedFd::from(dummy);
    let (tx, _rx) = std::sync::mpsc::sync_channel(1);
    let covered: std::collections::BTreeSet<MountIdDev> = [mnt(51, 8, 1)].into_iter().collect();
    // A spent drive with a cursor and a gap.
    let drive = super::StartupDriveOutcome {
        outcome: super::MarkPassOutcome {
            covered: covered.clone(),
            uncovered: 14,
            attempted: 4086,
            spent: true,
            resume_after: Some(std::path::PathBuf::from("/mnt/m4136")),
            table_gap: false,
        },
        slices: 1,
    };
    let pending = super::pending_arming_from_drive(group, tx, drive, 64, true);
    assert_eq!(pending.covered, covered);
    assert!(pending.initial_gap_owed, "14 uncovered owes the gap");
    assert_eq!(
        pending.remark_cursor,
        Some(std::path::PathBuf::from("/mnt/m4136")),
        "the first periodic resumes after the startup cursor"
    );
    assert_eq!(pending.fionread_unit, 64);
    assert!(pending.fionread_exact);
    // A wrapped drive with full coverage owes no gap and resets.
    let dummy = std::fs::File::open("/dev/null").unwrap();
    let group = std::os::fd::OwnedFd::from(dummy);
    let (tx, _rx) = std::sync::mpsc::sync_channel(1);
    let drive = super::StartupDriveOutcome {
        outcome: super::MarkPassOutcome {
            covered: covered.clone(),
            uncovered: 0,
            attempted: 4100,
            spent: false,
            resume_after: None,
            table_gap: false,
        },
        slices: 2,
    };
    let pending = super::pending_arming_from_drive(group, tx, drive, 64, false);
    assert_eq!(pending.covered, covered);
    assert!(!pending.initial_gap_owed, "full coverage owes no gap");
    assert_eq!(pending.remark_cursor, None, "a wrapped rotation resets");
    // The boundary: a single uncovered mount — exactly the
    // table-gap-only shape — still owes the gap.
    let dummy = std::fs::File::open("/dev/null").unwrap();
    let group = std::os::fd::OwnedFd::from(dummy);
    let (tx, _rx) = std::sync::mpsc::sync_channel(1);
    let drive = super::StartupDriveOutcome {
        outcome: super::MarkPassOutcome {
            covered,
            uncovered: 1,
            attempted: 1,
            spent: false,
            resume_after: None,
            table_gap: true,
        },
        slices: 1,
    };
    let pending = super::pending_arming_from_drive(group, tx, drive, 64, true);
    assert!(pending.initial_gap_owed, "one uncovered mount owes the gap");
}

/// The host's mount table and a descriptor that is no fanotify group, so that
/// `fanotify_mark` fails whatever the privileges are.
fn refused_mark_fixture() -> (Vec<super::MountToMark>, std::os::fd::OwnedFd) {
    let table = super::read_mount_table(
        std::path::Path::new("/proc/self/mountinfo"),
        super::MOUNTINFO_CAP,
        &mut || true,
    );
    let not_a_group = std::os::fd::OwnedFd::from(std::fs::File::open("/dev/null").unwrap());
    (table.mounts, not_a_group)
}

/// A mark the kernel refuses is resolved and never credited.
#[test]
fn learn_refused_arming_mark_is_not_credited() {
    let (mounts, not_a_group) = refused_mark_fixture();
    let root = std::path::Path::new("/");
    let outcome = super::try_mark_filesystem(&not_a_group, root, &mounts);
    assert!(outcome.resolved.is_some(), "the root mount resolves");
    assert_eq!(outcome.marked, None, "a refused mark is no coverage");
}

#[test]
fn learn_refused_remark_is_not_credited() {
    let (mounts, not_a_group) = refused_mark_fixture();
    let shared = std::sync::Arc::new(std::sync::Mutex::new(Some(not_a_group)));
    let root = std::path::Path::new("/");
    let outcome = super::try_mark_filesystem_shared(&shared, root, &mounts);
    assert!(outcome.resolved.is_some(), "the root mount resolves");
    assert_eq!(outcome.marked, None, "a refused mark is no coverage");
}
