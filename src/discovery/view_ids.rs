//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
<<<<<<< HEAD
//! One allocator for process-view IDs, built beside the inline code.
//!
//! Beside-built owner (base `810cadbdb`): this module will own view-ID
//! allocation once the component switch lands. Until the switch it is
//! declared `#[cfg(test)]` and changes no shipped byte.
//!
//! Old owner: the inline allocator in `super::engine` (fields
//! `next_view_id`, `retired_view_ids`, `held_view_ids`, `named_view_ids`
//! at `src/discovery/engine.rs:789-807`; methods `allocate_view_id`,
//! `allocate_view_id_inner`, `allocate_view_id_for_newcomer`,
//! `release_view_id`, `retain_view_id`, `refresh_held_view_ids` and
//! `held_view_id_count`). Every method is mirrored live in
//! `view_ids/MIRRORS.toml`.
//!
//! Same behaviour as the old owner: same bounds, same refusals, same
//! text. The pick stays last-in-first-out among the available IDs and
//! the carried-row holdback is unchanged: a retired ID whose previous
//! generation still has a committed row stays on the free list and is
//! skipped until the last naming row retires. The two refusal texts are
//! byte-identical to the old `bail!`/`anyhow!` sites.
//!
//! Interface map (the plan's `mint`, `reuse`, `retire_checked` trio):
//! `retire_checked` is the free-list tail of `release_view_id` where
//! rows exist (dedup push; the named-set holdback verdict applies on
//! every call, duplicate or not), and
//! `retire_rowless` is the same tail where no rows exist (dedup push,
//! no verdict — the old code skips it entirely there); `allocate`
//! chains the private peek to the private handout and falls through to
//! `mint`, exactly like `allocate_view_id_inner`; `retain` is the floor
//! advance of `retain_view_id`; `refresh` rebuilds both sets like
//! `refresh_held_view_ids`. What stays on `Engine` at the switch: the
//! inventory branches, the collected-Finish branch, the exit-proof and
//! view-log touches, the newcomer eviction retry, the per-release table
//! cleanup, the modules-empty fast path with its lazy refresh, and the
//! commit-epoch cache clear. The handout takes a `RetiredId` that only
//! the two retire paths and the private peek return; the token is
//! single-use and non-`Copy`, and handout re-proves availability with
//! a typed refusal in every build. The table audit lands with the
//! switch.
//!
//! Parity method, two layers. The twin tests below replay the old
//! unit-test vectors (each cites its source test) with the old
//! expectations, plus generated edge cases for the orders and bounds
//! the old tests leave implicit; they pin this side to absolute values
//! and run under the sibling wire. The live differential suite in
//! `view_ids/differential.rs` runs recorded admit/retire/holdback
//! traces against the real old methods and this allocator and asserts
//! equal typed outcomes and state after every event; it needs the
//! engine-child wire documented in that file, since the old methods are
//! private to `super::engine`. The old tests keep passing unchanged
//! and pin the old side.
//!
//! Observer tier: this module names no PKCS#11 item.
=======
//! The view-ID allocator lives in the model crate. The shipped engine still
//! allocates through its own fields; `view_ids/differential.rs` checks the two
//! against each other until the view table takes the allocator over.
>>>>>>> a9662cf0c (refactor: add crates/model for shared words and view numbers)

pub(crate) use p11scope_model::ViewIdAllocator;

#[cfg(test)]
mod tests {
    /// The allocator's refusal-text tests assume this ceiling.
    #[test]
<<<<<<< HEAD
    fn twin_monotonic_mint_then_ceiling_refusal() {
        assert_eq!(
            MAX_SCAN_PIDS, 1024,
            "the refusal text below pins this bound"
        );
        let mut alloc = ViewIdAllocator::new();
        assert_eq!(alloc.allocate(MAX_SCAN_PIDS).unwrap(), ProcessViewId(0));
        assert_eq!(alloc.allocate(MAX_SCAN_PIDS).unwrap(), ProcessViewId(1));
        alloc.next = MAX_SCAN_PIDS as u32;
        let error = alloc.allocate(MAX_SCAN_PIDS).unwrap_err();
        assert_eq!(
            error.to_string(),
            "capture process-view capacity 1024 is exhausted"
        );
        assert_eq!(alloc.next, MAX_SCAN_PIDS as u32);
    }

    /// Twin of `retired_view_ids_are_reused_for_new_generations`:
    /// at the ceiling a retired ID recycles
    /// into the next admission, and the pool is empty after.
    #[test]
    fn twin_retired_reuse_at_capacity() {
        let mut alloc = ViewIdAllocator::new();
        alloc.next = MAX_SCAN_PIDS as u32;
        assert!(alloc.allocate(MAX_SCAN_PIDS).is_err());
        // `Engine::empty` has no modules, so the old release takes the
        // modules-empty path and holds nothing: the named set stays empty.
        assert!(alloc.retire_checked(ProcessViewId(7)).is_some());
        assert_eq!(alloc.allocate(MAX_SCAN_PIDS).unwrap(), ProcessViewId(7));
        assert!(alloc.allocate(MAX_SCAN_PIDS).is_err());
    }

    /// Twin of `release_view_id_double_release_is_a_silent_noop`:
    /// the retired pool holds the ID once,
    /// so it is reused exactly once and the sequence stays consistent.
    #[test]
    fn twin_double_release_is_silent_noop() {
        let mut alloc = ViewIdAllocator::new();
        let first = alloc.allocate(MAX_SCAN_PIDS).unwrap();
        let second = alloc.allocate(MAX_SCAN_PIDS).unwrap();
        assert_eq!((first, second), (ProcessViewId(0), ProcessViewId(1)));
        assert!(alloc.retire_checked(first).is_some());
        assert!(
            alloc.retire_checked(first).is_none(),
            "a duplicate retirement lists nothing new and yields no token"
        );
        assert_eq!(
            alloc.allocate(MAX_SCAN_PIDS).unwrap(),
            first,
            "the released ID is reused exactly once"
        );
        assert_eq!(
            alloc.allocate(MAX_SCAN_PIDS).unwrap(),
            ProcessViewId(2),
            "no duplicate retired entry mints the ID to a second live view"
        );
        assert!(alloc.retired.is_empty());
    }

    /// Twin of `released_view_ids_are_reused_end_to_end`:
    /// the next admission reuses the exact
    /// released ID value, not just a count.
    #[test]
    fn twin_reuse_end_to_end_values() {
        let mut alloc = ViewIdAllocator::new();
        let first = alloc.allocate(MAX_SCAN_PIDS).unwrap();
        alloc.retain(first, MAX_SCAN_PIDS).unwrap();
        let second = alloc.allocate(MAX_SCAN_PIDS).unwrap();
        alloc.retain(second, MAX_SCAN_PIDS).unwrap();
        assert_eq!((first, second), (ProcessViewId(0), ProcessViewId(1)));
        assert!(alloc.retire_checked(first).is_some());
        assert_eq!(alloc.allocate(MAX_SCAN_PIDS).unwrap(), first);
    }

    /// Twin of `view_id_ceiling_follows_max_scan_pids`:
    /// the ceiling is read live at each call
    /// from the caller's argument — the same allocator admits under one
    /// cap and refuses under a lowered one, with no stored copy to go
    /// stale. This is the path the switch uses: the `Engine` forwarder
    /// passes the current `max_scan_pids` at each call.
    #[test]
    fn twin_ceiling_follows_max_scan_pids() {
        let mut alloc = ViewIdAllocator::new();
        alloc.next = 256;
        assert!(alloc.allocate(300).is_ok());
        assert!(alloc.allocate(256).is_err());
        // Retaining follows the same per-call ceiling.
        let mut alloc = ViewIdAllocator::new();
        alloc.retain(ProcessViewId(9), 300).unwrap();
        assert_eq!(alloc.next, 10);
        assert!(alloc.retain(ProcessViewId(10), 10).is_err());
        assert!(alloc.retain(ProcessViewId(9), 11).is_ok());
    }

    /// Twin of `retain_view_id_advances_the_floor_and_names_the_ceiling`:
    /// retaining pins the floor past the ID,
    /// and the ceiling refusal names the effective value byte-exactly.
    #[test]
    fn twin_retain_advances_floor_and_names_ceiling() {
        let mut alloc = ViewIdAllocator::new();
        alloc.retain(ProcessViewId(1), 2).unwrap();
        assert_eq!(alloc.next, 2);
        assert!(alloc.allocate(2).is_err());
        let error = alloc.retain(ProcessViewId(2), 2).unwrap_err();
        assert_eq!(
            error.to_string(),
            "capture process-view capacity 2 is exhausted"
        );
    }

    /// The ID-space overflow guard pins the same text as the old mint
    /// and retain paths; like `owner_id_exhaustion_does_not_wrap_or_create_reservation`
    /// (`inventory_owner_tests.rs:217`) it refuses without burning or
    /// wrapping. On 32-bit targets the ceiling check always fires first
    /// (the ceiling cannot exceed the ID space there), so this edge
    /// exists only on 64-bit, exactly like the old code.
    #[test]
    fn twin_id_space_overflow_refuses_without_burn() {
        #[cfg(target_pointer_width = "64")]
        {
            let mut alloc = ViewIdAllocator::new();
            alloc.next = u32::MAX;
            let error = alloc.allocate(usize::MAX).unwrap_err();
            assert_eq!(error.to_string(), "process view ID space exhausted");
            assert_eq!(alloc.next, u32::MAX);
            let error = alloc
                .retain(ProcessViewId(u32::MAX), usize::MAX)
                .unwrap_err();
            assert_eq!(error.to_string(), "process view ID space exhausted");
            // The top ID itself never mints: the increment fails
            // before the handout, so the refusal names the space end
            // and the floor stays put.
            let mut alloc = ViewIdAllocator::new();
            alloc.next = u32::MAX - 1;
            assert_eq!(alloc.mint(usize::MAX).unwrap(), ProcessViewId(u32::MAX - 1));
            assert_eq!(alloc.next, u32::MAX);
            assert_eq!(
                alloc.mint(usize::MAX).unwrap_err().to_string(),
                "process view ID space exhausted"
            );
            assert_eq!(alloc.next, u32::MAX);
        }
    }

    /// Twin of the maintained-set phases of
    /// `carried_fix2_release_holds_only_named_ids` (with the
    /// maintained-state releases): with the named set already built,
    /// a release holds its ID exactly when a committed row still names
    /// it; while held, allocation mints past it and the ID waits on the
    /// free list; once the rebuild re-owns the row under the carrier,
    /// the freed ID recycles first and a rowless release recycles at
    /// once with no commit between. The lazy first-release vector
    /// (`:123085-123104`) runs live in the differential suite, which
    /// also proves the call-site composition.
    #[test]
    fn twin_holdback_skips_named_ids() {
        const MO_R: u32 = 90;
        const MO_L: u32 = 91;
        const CARRIED: u32 = u32::MAX - 2;
        let view_r = ProcessViewId(MO_R);
        let mut alloc = ViewIdAllocator::new();
        alloc.next = 100;
        alloc.refresh(BTreeSet::from([MO_R, MO_L]));
        // R exits while its row still names it: the release holds the ID.
        assert!(
            alloc.retire_checked(view_r).is_none(),
            "a held retirement lists the ID but yields no token"
        );
        assert_eq!(alloc.held_count(), 1, "a named release holds its ID");
        // While the ID is held, allocation mints past it.
        assert_eq!(
            alloc.allocate(MAX_SCAN_PIDS).unwrap(),
            ProcessViewId(100),
            "allocation skips the held ID"
        );
        assert!(
            alloc.retired.contains(&MO_R),
            "the held ID waits on the free list"
        );
        // A ghost entry poisons the named set first, so the exact-set
        // assert below proves the refresh rebuilt it.
        alloc.named.insert(1000);
        alloc.refresh(BTreeSet::from([MO_L, CARRIED]));
        assert_eq!(
            alloc.held_count(),
            0,
            "a carrier-owned row holds no numeric ID"
        );
        assert_eq!(
            alloc.named,
            BTreeSet::from([MO_L, CARRIED]),
            "the commit refresh rebuilds the named set exactly"
        );
        // The freed ID recycles into a rowless view, which exits at once.
        assert_eq!(
            alloc.allocate(MAX_SCAN_PIDS).unwrap(),
            view_r,
            "the freed ID recycles first"
        );
        assert!(alloc.retire_checked(view_r).is_some());
        assert!(
            alloc.retired.contains(&MO_R),
            "the released ID returns to the free list"
        );
        assert_eq!(alloc.held_count(), 0, "a rowless release holds nothing");
        assert_eq!(
            alloc.allocate(MAX_SCAN_PIDS).unwrap(),
            view_r,
            "the rowless release recycles at once, with no commit between"
        );
    }

    /// Generated edge case: reuse is last-in-first-out among the
    /// available IDs. The old code documents this order in its pick
    /// comment (`engine.rs:18723`) but no old test retires more than
    /// one ID at a time.
    #[test]
    fn twin_reuse_is_last_in_first_out() {
        let mut alloc = ViewIdAllocator::new();
        for id in [5, 6, 7] {
            assert!(alloc.retire_checked(ProcessViewId(id)).is_some());
        }
        assert_eq!(alloc.allocate(MAX_SCAN_PIDS).unwrap(), ProcessViewId(7));
        assert_eq!(alloc.allocate(MAX_SCAN_PIDS).unwrap(), ProcessViewId(6));
        assert_eq!(alloc.allocate(MAX_SCAN_PIDS).unwrap(), ProcessViewId(5));
        assert!(alloc.retired.is_empty());
    }

    /// Generated edge case: the pick skips held IDs wherever they sit,
    /// keeps their free-list order, mints while every free ID is held,
    /// and hands a freed ID out again on its own once the last naming
    /// row retires.
    #[test]
    fn twin_reuse_skips_held_and_keeps_order() {
        let mut alloc = ViewIdAllocator::new();
        for id in [5, 6, 7] {
            assert!(alloc.retire_checked(ProcessViewId(id)).is_some());
        }
        alloc.refresh(BTreeSet::from([6]));
        assert_eq!(alloc.allocate(MAX_SCAN_PIDS).unwrap(), ProcessViewId(7));
        assert_eq!(alloc.allocate(MAX_SCAN_PIDS).unwrap(), ProcessViewId(5));
        assert_eq!(alloc.retired, vec![6], "the held ID waits on the free list");
        assert_eq!(
            alloc.allocate(MAX_SCAN_PIDS).unwrap(),
            ProcessViewId(0),
            "with every free ID held, allocation mints"
        );
        alloc.refresh(BTreeSet::new());
        assert_eq!(
            alloc.allocate(MAX_SCAN_PIDS).unwrap(),
            ProcessViewId(6),
            "the freed ID becomes available on its own"
        );
    }

    /// Generated edge case: the peek-then-handout token flow removes
    /// exactly the handed ID and reports none when the list is empty.
    #[test]
    fn twin_peek_then_handout_removes_only_handed_id() {
        let mut alloc = ViewIdAllocator::new();
        assert!(alloc.retire_checked(ProcessViewId(5)).is_some());
        assert!(alloc.retire_checked(ProcessViewId(6)).is_some());
        let token = alloc.next_reusable().unwrap();
        assert_eq!(token.id(), 6);
        assert_eq!(alloc.retired, vec![5, 6], "the peek removes nothing");
        assert_eq!(alloc.reuse(token).unwrap(), ProcessViewId(6));
        assert_eq!(alloc.retired, vec![5]);
        let token = alloc.next_reusable().unwrap();
        assert_eq!(alloc.reuse(token).unwrap(), ProcessViewId(5));
        assert_eq!(alloc.next_reusable(), None);
    }

    /// The single-use contract, in release-shaped logic: two tokens for
    /// one ID hand it out exactly once, and the loser is refused with
    /// the exact typed reason instead of minting a second live view.
    /// The retire-issued token is invalidated by the handout too.
    #[test]
    fn contract_reuse_refuses_second_token_for_same_id() {
        let mut alloc = ViewIdAllocator::new();
        let issued = alloc.retire_checked(ProcessViewId(5)).unwrap();
        let first = alloc.next_reusable().unwrap();
        let second = alloc.next_reusable().unwrap();
        assert_eq!(alloc.reuse(first).unwrap(), ProcessViewId(5));
        assert_eq!(
            alloc.reuse(second),
            Err(ReuseRefused::Absent { id: 5 }),
            "the peeked duplicate is refused"
        );
        assert_eq!(
            alloc.reuse(issued),
            Err(ReuseRefused::Absent { id: 5 }),
            "the retire-issued token is refused after the handout"
        );
        assert!(alloc.retired.is_empty());
    }

    /// The holdback contract, in release-shaped logic: a token peeked
    /// while available is refused once a refresh holds its ID, the
    /// refusal touches no set, and the other listed ID still hands out.
    #[test]
    fn contract_reuse_refuses_id_held_after_peek() {
        let mut alloc = ViewIdAllocator::new();
        assert!(alloc.retire_checked(ProcessViewId(5)).is_some());
        assert!(alloc.retire_checked(ProcessViewId(6)).is_some());
        let token = alloc.next_reusable().unwrap();
        assert_eq!(token.id(), 6);
        alloc.refresh(BTreeSet::from([6]));
        assert_eq!(
            alloc.reuse(token),
            Err(ReuseRefused::Held { id: 6 }),
            "the refresh-staled token is refused"
        );
        assert_eq!(alloc.retired, vec![5, 6], "a refusal removes nothing");
        assert_eq!(alloc.held, BTreeSet::from([6]));
        assert_eq!(
            alloc.allocate(MAX_SCAN_PIDS).unwrap(),
            ProcessViewId(5),
            "the other listed ID still hands out"
        );
    }

    /// The issuance contract: a fresh rowless retirement yields the one
    /// token that hands the ID out, while duplicate and held
    /// retirements list (or keep listed) the ID but yield no token.
    #[test]
    fn contract_retire_issues_only_immediately_reusable() {
        let mut alloc = ViewIdAllocator::new();
        let token = alloc.retire_checked(ProcessViewId(5)).unwrap();
        assert_eq!(alloc.reuse(token).unwrap(), ProcessViewId(5));
        assert!(alloc.retire_checked(ProcessViewId(6)).is_some());
        assert!(
            alloc.retire_checked(ProcessViewId(6)).is_none(),
            "a duplicate retirement yields no token"
        );
        alloc.refresh(BTreeSet::from([7]));
        assert!(
            alloc.retire_checked(ProcessViewId(7)).is_none(),
            "a held retirement yields no token"
        );
        assert_eq!(alloc.retired, vec![6, 7]);
        assert_eq!(alloc.held, BTreeSet::from([7]));
    }

    /// A duplicate retirement still applies the holdback verdict: an ID
    /// listed while no row named it is held once a row names it again,
    /// exactly like the old tail, whose dedup skips only the push.
    #[test]
    fn twin_duplicate_retire_reapplies_holdback_verdict() {
        let mut alloc = ViewIdAllocator::new();
        assert!(alloc.retire_checked(ProcessViewId(7)).is_some());
        assert_eq!(alloc.held_count(), 0);
        alloc.named.insert(7);
        assert!(
            alloc.retire_checked(ProcessViewId(7)).is_none(),
            "the duplicate retirement yields no token"
        );
        assert_eq!(
            alloc.retired,
            vec![7],
            "the duplicate retirement lists nothing twice"
        );
        assert_eq!(alloc.held_count(), 1, "the duplicate verdict holds the ID");
        assert_eq!(
            alloc.allocate(MAX_SCAN_PIDS).unwrap(),
            ProcessViewId(0),
            "allocation skips the newly held ID"
        );
    }

    /// The rowless path of `release_view_id`: with no committed rows no
    /// verdict can hold anything, even when the named set carries a
    /// stale entry — so the retirement is immediately reusable. Twin of
    /// the rowless-engine phase.
    #[test]
    fn contract_rowless_retire_pushes_without_verdict() {
        let mut alloc = ViewIdAllocator::new();
        alloc.named.insert(7);
        let token = alloc.retire_rowless(ProcessViewId(7)).unwrap();
        assert_eq!(alloc.held_count(), 0, "no rows means no held IDs");
        assert_eq!(alloc.reuse(token).unwrap(), ProcessViewId(7));
        assert!(alloc.retire_rowless(ProcessViewId(8)).is_some());
        assert!(
            alloc.retire_rowless(ProcessViewId(8)).is_none(),
            "a duplicate rowless retirement yields no token"
        );
    }

    /// Generated edge case: at a zero ceiling every mint and retain
    /// refuses, but a retired ID still recycles because the old pick
    /// runs before the ceiling check.
    #[test]
    fn twin_zero_ceiling_refuses_mint_but_recycles() {
        let mut alloc = ViewIdAllocator::new();
        assert_eq!(
            alloc.allocate(0).unwrap_err().to_string(),
            "capture process-view capacity 0 is exhausted"
        );
        assert_eq!(
            alloc.retain(ProcessViewId(0), 0).unwrap_err().to_string(),
            "capture process-view capacity 0 is exhausted"
        );
        assert!(alloc.retire_checked(ProcessViewId(9)).is_some());
        assert_eq!(alloc.allocate(0).unwrap(), ProcessViewId(9));
    }

    /// Generated edge case: the retain floor only ever advances.
    #[test]
    fn twin_retain_never_moves_floor_backwards() {
        let mut alloc = ViewIdAllocator::new();
        alloc.retain(ProcessViewId(5), MAX_SCAN_PIDS).unwrap();
        assert_eq!(alloc.next, 6);
        alloc.retain(ProcessViewId(2), MAX_SCAN_PIDS).unwrap();
        assert_eq!(alloc.next, 6, "the floor only advances");
    }

    /// Generated edge case: the ceiling is exclusive — minting at one
    /// below it succeeds once and the next admission refuses.
    #[test]
    fn twin_mint_boundary_is_exclusive() {
        let mut alloc = ViewIdAllocator::new();
        alloc.next = 3;
        assert_eq!(alloc.mint(4).unwrap(), ProcessViewId(3));
        assert_eq!(
            alloc.allocate(4).unwrap_err().to_string(),
            "capture process-view capacity 4 is exhausted"
        );
    }

    /// The ceiling lives entirely outside the allocator: the same
    /// instance refuses, admits and retains under whatever cap the
    /// caller passes at each call, so no stored copy can go stale when
    /// discovery reassigns `--max-scan-pids` after construction.
    #[test]
    fn twin_ceiling_is_read_per_call_not_stored() {
        let mut alloc = ViewIdAllocator::new();
        alloc.next = 5;
        assert_eq!(
            alloc.allocate(4).unwrap_err().to_string(),
            "capture process-view capacity 4 is exhausted"
        );
        assert_eq!(alloc.next, 5, "a refused mint burns nothing");
        assert_eq!(alloc.allocate(6).unwrap(), ProcessViewId(5));
        assert_eq!(
            alloc.retain(ProcessViewId(9), 9).unwrap_err().to_string(),
            "capture process-view capacity 9 is exhausted"
        );
        alloc.retain(ProcessViewId(7), 10).unwrap();
        assert_eq!(alloc.next, 8);
        assert_eq!(alloc.allocate(10).unwrap(), ProcessViewId(8));
    }

    /// Every lane file carries SPDX identity: an inline header, an exact
    /// `REUSE.toml` path entry resolving to the project license, or a
    /// `.license` sidecar with the SPDX lines. Commentless artifacts
    /// cannot take a header, so the annotation is their identity; a future uncovered file — or a new
    /// subdirectory, which this shallow enumeration refuses to skip —
    /// fails here instead of shipping anonymously.
    #[test]
    fn lane_files_carry_spdx_identity() {
        fn has_spdx(prefix: &[u8]) -> bool {
            let needle = b"SPDX-License-Identifier";
            prefix.windows(needle.len()).any(|window| window == needle)
        }

        let root = env!("CARGO_MANIFEST_DIR");
        let reuse = std::fs::read_to_string(format!("{root}/REUSE.toml")).expect("read REUSE.toml");
        let mut files = vec![String::from("src/discovery/view_ids.rs")];
        let mut dir: Vec<String> = std::fs::read_dir(format!("{root}/src/discovery/view_ids"))
            .expect("read view_ids dir")
            .map(|entry| {
                let entry = entry.expect("dir entry");
                assert!(
                    entry.file_type().expect("file type").is_file(),
                    "extend this test to cover {}",
                    entry.path().display()
                );
                format!(
                    "src/discovery/view_ids/{}",
                    entry.file_name().into_string().expect("utf-8 name")
                )
            })
            .collect();
        dir.sort();
        files.extend(dir);
        let mut uncovered = Vec::new();
        for file in &files {
            let content = std::fs::read(format!("{root}/{file}")).expect("read lane file");
            if has_spdx(&content[..content.len().min(500)]) {
                continue;
            }
            let quoted = format!("\"{file}\"");
            if let Some(at) = reuse.find(quoted.as_str()) {
                let window = &reuse[at..(at + 800).min(reuse.len())];
                let block_end = window.find("[[annotations]]").unwrap_or(window.len());
                assert!(
                    window[..block_end].contains("SPDX-License-Identifier = \"GPL-3.0-or-later\""),
                    "{file} is REUSE-annotated but not GPL-3.0-or-later"
                );
                continue;
            }
            let sidecar = std::fs::read(format!("{root}/{file}.license")).unwrap_or_default();
            if has_spdx(&sidecar[..sidecar.len().min(500)]) {
                continue;
            }
            uncovered.push(file.clone());
        }
        assert!(
            uncovered.is_empty(),
            "lane files without SPDX identity: {uncovered:?}"
        );
=======
    fn scan_ceiling_is_the_pinned_one() {
        assert_eq!(crate::discovery::engine::MAX_SCAN_PIDS, 1024);
>>>>>>> a9662cf0c (refactor: add crates/model for shared words and view numbers)
    }
}
