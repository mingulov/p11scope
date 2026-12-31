// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov

    // The one-file table: every way one file gets several names or numbers,
    // by which name was seen first and when the change comes.
    //
    // Rows: one scenario each. Columns: FIRST (which name the first look saw
    // first) and WHEN (the change comes before the first look, between two
    // looks, or after the last; rows without a change run once per first
    // name, and single-name rows run once). Each cell asserts two things:
    // the module files one object for one file and stays apart for two, and
    // the identity of an unchanged file never changes during the recording
    // (every `known_as` triple seen at the first look is still there after
    // every later look; new files may add triples, never move old ones).
    //
    // Kernel answers are scripted. Where the module owns a recording of the
    // real numbers the row names it; where the scripted verdict stands in
    // for a kernel answer nobody recorded, the row says "assumed". Every
    // cell runs in milliseconds with real temp files plus forged numbers,
    // in every normal test run. Each row runs on its own thread, so
    // scripted filesystem fakes never leak into another row.

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum First {
        A,
        B,
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum When {
        Still,
        Before,
        Between,
        After,
    }

    /// One row of the table: the scenario, its columns, and what the module
    /// must file. `before`/`after` are the object counts while the change
    // has not come yet and once it has (equal without a change). `kernel`
    // and `source` are read by humans, not by code.
    #[allow(dead_code)]
    struct TableRow {
        name: &'static str,
        kernel: &'static str,
        source: &'static str,
        answer: ScriptedAnswer,
        before: usize,
        after: usize,
        cells: &'static [(First, When)],
        run: fn(&TableRow, &tempfile::TempDir, First, When),
    }

    const PAIR: &[(First, When)] = &[(First::A, When::Still), (First::B, When::Still)];
    const SOLO: &[(First, When)] = &[(First::A, When::Still)];
    const TIMED: &[(First, When)] = &[
        (First::A, When::Before),
        (First::A, When::Between),
        (First::A, When::After),
        (First::B, When::Before),
        (First::B, When::Between),
        (First::B, When::After),
    ];
    const TIMED_SOLO: &[(First, When)] =
        &[(First::A, When::Before), (First::A, When::Between), (First::A, When::After)];

    static TABLE: &[TableRow] = &[
        TableRow {
            name: "btrfs_stat_maps_split",
            kernel: "one file: stat shows the subvolume device, maps the filesystem one",
            source: "recorded: stat 0:37 vs maps 0:35 (corpus file_keys.txt, live host)",
            answer: ScriptedAnswer::Apart,
            before: 1,
            after: 1,
            cells: PAIR,
            run: row_btrfs_stat_maps_split,
        },
        TableRow {
            name: "btrfs_same_ino_two_subvols",
            kernel: "two files: one maps key for two subvolume files with cloned bytes",
            source: "numbers recorded (00:23 45598 twice); Apart verdict assumed",
            answer: ScriptedAnswer::Apart,
            before: 0,
            after: 0,
            cells: PAIR,
            run: row_btrfs_same_ino_two_subvols,
        },
        TableRow {
            name: "overlay_pre68",
            kernel: "one file: maps shows the backing file below the overlay",
            source: "recorded: 6.1/6.6 backing rendering; one file by the shared lower dir",
            answer: ScriptedAnswer::OneFile,
            before: 1,
            after: 1,
            cells: PAIR,
            run: row_overlay_pre68,
        },
        TableRow {
            name: "overlay_post68_agree",
            kernel: "one file: maps and the open file agree from 6.8 on",
            source: "recorded: per-overlay devices (two-containers scene, 6.8+)",
            answer: ScriptedAnswer::OneFile,
            before: 1,
            after: 1,
            cells: PAIR,
            run: row_overlay_post68_agree,
        },
        TableRow {
            name: "two_overlays_one_lower",
            kernel: "one file under two overlay devices (two containers, one image)",
            source: "recorded: minors 102/104 (docker); one file by the shared lower dir",
            answer: ScriptedAnswer::OneFile,
            before: 1,
            after: 1,
            cells: PAIR,
            run: row_two_overlays_one_lower,
        },
        TableRow {
            name: "xino_off_same_numbers",
            kernel: "two files: a chmod copy-up keeps the number without xino",
            source: "ino sharing recorded (keys.rs); Apart verdict assumed",
            answer: ScriptedAnswer::Apart,
            before: 2,
            after: 2,
            cells: PAIR,
            run: row_xino_off_same_numbers,
        },
        TableRow {
            name: "xino_off_written_copy",
            kernel: "two files: a written copy keeps the number without xino",
            source: "ino sharing recorded (keys.rs); Apart verdict assumed",
            answer: ScriptedAnswer::Apart,
            before: 2,
            after: 2,
            cells: PAIR,
            run: row_xino_off_written_copy,
        },
        TableRow {
            name: "xino_on_composed_numbers",
            kernel: "two files: a chmod copy-up gets a composed number with xino",
            source: "assumed: composed upper ino; Apart truthful (different files)",
            answer: ScriptedAnswer::Apart,
            before: 2,
            after: 2,
            cells: PAIR,
            run: row_xino_on_composed_numbers,
        },
        TableRow {
            name: "bind_mount_two_mount_ids",
            kernel: "one file reached through two mounts: one key, two mount ids",
            source: "constructed; unique-number rule from the allowlist (recorded)",
            answer: ScriptedAnswer::OneFile,
            before: 1,
            after: 1,
            cells: PAIR,
            run: row_bind_mount_two_mount_ids,
        },
        TableRow {
            name: "hard_link",
            kernel: "one file with two directory entries: one number, two paths",
            source: "constructed link; alias rule recorded (scopebase FS01 vector)",
            answer: ScriptedAnswer::Apart,
            before: 1,
            after: 1,
            cells: PAIR,
            run: row_hard_link,
        },
        TableRow {
            name: "map_files_like_for_like",
            kernel: "a file known only by its map_files stat meets the held file",
            source: "recorded: map_files stat equals fstat (probed 6.6/7.0)",
            answer: ScriptedAnswer::Apart,
            before: 1,
            after: 1,
            cells: SOLO,
            run: row_map_files_like_for_like,
        },
        TableRow {
            name: "two_mounts_identical_images",
            kernel: "two files: two mounts of byte-identical images repeat every number",
            source: "shape from 9b9792d; Apart truthful (different superblocks)",
            answer: ScriptedAnswer::Apart,
            before: 2,
            after: 2,
            cells: PAIR,
            run: row_two_mounts_identical_images,
        },
        TableRow {
            name: "tmpfs_repeating_numbers",
            kernel: "a wrapped tmpfs counter repeats one number for files with equal bytes",
            source: "constructed; no join without proof (wrapping counter, allowlist)",
            answer: ScriptedAnswer::OneFile,
            before: 1,
            after: 1,
            cells: PAIR,
            run: row_tmpfs_repeating_numbers,
        },
        TableRow {
            name: "smb_bytes_decide",
            kernel: "a server that chooses numbers: one number, other bytes, another file",
            source: "constructed; server numbers from the allowlist (recorded table)",
            answer: ScriptedAnswer::OneFile,
            before: 1,
            after: 1,
            cells: PAIR,
            run: row_smb_bytes_decide,
        },
        TableRow {
            name: "copy_up_of_second",
            kernel: "the second container copies the library up; the copy is a file of its own",
            source: "recorded: upper copy with a new number (two-containers scene)",
            answer: ScriptedAnswer::OneFile,
            before: 1,
            after: 2,
            cells: TIMED,
            run: row_copy_up_of_second,
        },
        TableRow {
            name: "copy_up_of_first",
            kernel: "the first-seen container copies up; the file goes on under the other name",
            source: "recorded: same scene; the R69 row (first name lost mid-recording)",
            answer: ScriptedAnswer::OneFile,
            before: 1,
            after: 2,
            cells: TIMED,
            run: row_copy_up_of_first,
        },
        TableRow {
            name: "copy_up_twice",
            kernel: "both containers copy up; the held original outlives both names",
            source: "recorded shapes, twice in a row; original kept by its held files",
            answer: ScriptedAnswer::OneFile,
            before: 1,
            after: 3,
            cells: TIMED,
            run: row_copy_up_twice,
        },
        TableRow {
            name: "changed_name_stays_changed",
            kernel: "a name that changed answers changed on every later look, even re-read",
            source: "53a40a6580 and its part_016 test, at module level",
            answer: ScriptedAnswer::OneFile,
            before: 1,
            after: 1,
            cells: TIMED_SOLO,
            run: row_changed_name_stays_changed,
        },
        TableRow {
            name: "rename_same_file",
            kernel: "one file moved to another name: same number, stepped change time",
            source: "recorded: rename bumps ctime (scopebase FS01 rename leg)",
            answer: ScriptedAnswer::Apart,
            before: 1,
            after: 1,
            cells: TIMED_SOLO,
            run: row_rename_same_file,
        },
        TableRow {
            name: "replaced_same_path",
            kernel: "a new file at the same path: new number, new bytes",
            source: "constructed; held numbers cannot be reused (C5.6 memory)",
            answer: ScriptedAnswer::Apart,
            before: 1,
            after: 2,
            cells: TIMED_SOLO,
            run: row_replaced_same_path,
        },
        TableRow {
            name: "rewrite_in_place",
            kernel: "one file written over in place: same number, new bytes",
            source: "recorded: rewrite moves the pin (scopebase vector, change corpus)",
            answer: ScriptedAnswer::Apart,
            before: 1,
            after: 0,
            cells: TIMED_SOLO,
            run: row_rewrite_in_place,
        },
        TableRow {
            name: "ino_reuse_after_delete",
            kernel: "the number goes to a new file after a delete; the pair contradicts",
            source: "ext4 immediate reuse (C5.6); Apart assumed for the forged pair",
            answer: ScriptedAnswer::Apart,
            before: 1,
            after: 0,
            cells: TIMED_SOLO,
            run: row_ino_reuse_after_delete,
        },
        TableRow {
            name: "answer_comes_late",
            kernel: "one file, but the kernel says so only after both views are in use",
            source: "constructed: the question fails for a moment (memory, rights, load)",
            answer: ScriptedAnswer::Unavailable(SHA),
            before: 2,
            after: 2,
            cells: TIMED,
            run: row_answer_comes_late,
        },
        TableRow {
            name: "answer_fails_for_a_moment",
            kernel: "one file, and the first questions fail for want of memory or a touch",
            source: "constructed: the answer is there when it is asked again at once",
            answer: ScriptedAnswer::OneFileAfterFailures(super::one_kernel_file::TRIES - 1),
            before: 1,
            after: 1,
            cells: PAIR,
            run: row_answer_fails_for_a_moment,
        },
        TableRow {
            name: "identity_read_before_comparison",
            kernel: "one file; the view of the second container is read before a pass compares it",
            source: "the reading of every pin while a library waits for its lost pin",
            answer: ScriptedAnswer::OneFile,
            before: 1,
            after: 1,
            cells: PAIR,
            run: row_identity_read_before_comparison,
        },
        TableRow {
            name: "container_ends",
            kernel: "a container ends and takes its name; the file goes on under the other",
            source: "recorded behavior (kept-name test); scene: container stop",
            answer: ScriptedAnswer::OneFile,
            before: 1,
            after: 1,
            cells: &[
                (First::A, When::Between),
                (First::A, When::After),
                (First::B, When::Between),
                (First::B, When::After),
            ],
            run: row_container_ends,
        },
    ];

    #[test]
    fn one_file_identity_table() {
        for row in TABLE {
            let name = row.name;
            std::thread::Builder::new()
                .name(format!("one-file-{name}"))
                .spawn(move || {
                    for &(first, when) in row.cells {
                        let dir = tempfile::tempdir().unwrap();
                        let_kernel_say_for_test(row.answer);
                        (row.run)(row, &dir, first, when);
                    }
                })
                .unwrap()
                .join()
                .unwrap();
        }
    }

    type KnownAs = (MappingFileKey, u64, Pin);

    /// The one row where two files have one identity and one digest: a copy with
    /// the numbers and the bytes of its original. They are one module by design.
    const ONE_MODULE_OF_TWO_FILES: &str = "xino_off_same_numbers";

    /// Whoever tells files apart asks for the identity and the digest.
    fn files_differ(pinned: &PinnedObjects, at: &str) {
        let all: Vec<_> = pinned.pinned().map(|it| (it.identity(), it.sha256)).collect();
        let different = all.iter().collect::<BTreeSet<_>>().len();
        let want = if at.starts_with(ONE_MODULE_OF_TWO_FILES) { 1 } else { all.len() };
        assert_eq!(different, want, "{at}: {all:?}");
    }

    /// One look: fold, count the objects, and check no known identity moved.
    /// New files may add triples, never move old ones.
    fn look(pinned: &mut PinnedObjects, known: &mut Vec<KnownAs>, want: usize, at: &str) {
        let (_, rows) = fold_same_kernel_files(pinned);
        let objects = pinned.pinned().count();
        assert_eq!(objects, want, "{at}: {objects} objects, want {want}");
        files_differ(pinned, at);
        let now: Vec<KnownAs> =
            pinned.by_id.values().map(|entry| entry.known_as()).collect();
        for triple in known.iter() {
            assert!(
                now.contains(triple),
                "{at}: the identity {triple:?} moved or is gone; now {now:?}"
            );
        }
        for triple in now {
            if !known.contains(&triple) {
                known.push(triple);
            }
        }
        let _ = rows;
    }

    /// Absorb `other` and hand back what it could not file, so apart rows
    /// can check the refusal is loud.
    fn absorb(pinned: &mut PinnedObjects, other: PinnedObjects, at: &str) -> Vec<Skipped> {
        own_all_raws(pinned);
        let skipped = pinned.absorb(other);
        own_all_raws(pinned);
        let _ = at;
        skipped
    }

    fn cell_name(row: &TableRow, first: First, when: When) -> String {
        format!("{} first={first:?} when={when:?}", row.name)
    }

    fn apart_entries(pinned: &PinnedObjects, at: &str) {
        let mut entries = pinned.by_id.values();
        let (one, other) = (entries.next().unwrap(), entries.next().unwrap());
        assert!(entries.next().is_none(), "{at}: exactly two objects");
        assert!(
            !one.names.are_of_one_file(&other.names),
            "{at}: the two objects must stay two files"
        );
    }

    fn quiet(pinned: &mut PinnedObjects, at: &str) {
        let (_, rows) = fold_same_kernel_files(pinned);
        assert!(rows.is_empty(), "{at}: unexpected rows: {rows:?}");
    }

