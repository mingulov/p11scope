
fn gen_script(rng: &mut Rng) -> oracle_read::FakeBudget {
    oracle_read::FakeBudget {
        units_left: [u64::MAX, 0, 1, 5, 64, 1000][rng.below(6)],
        spend_reason: [
            oracle_read::WORK_CEILING_REASON,
            oracle_read::SCAN_DEADLINE_REASON,
            "scripted terminal stop",
        ][rng.below(3)],
        stop: [
            None,
            Some(oracle_read::WORK_CEILING_REASON),
            Some("terminal"),
        ][rng.below(3)],
        window_left: [u64::MAX, 0, 3, 100][rng.below(4)],
        window_err: rng.below(10) == 0,
        leg: [0, 1, 4, 64, u64::MAX][rng.below(5)],
        policy: if rng.below(2) == 0 {
            oracle_read::Policy::Inventory
        } else {
            oracle_read::Policy::Other
        },
        scan_stop: None,
        recorded: 0,
        spent: 0,
    }
}

fn step_text(step: &procfs::MountinfoStep) -> String {
    match step {
        procfs::MountinfoStep::Complete(text) => format!("complete:{text:?}"),
        procfs::MountinfoStep::LegReached => "leg".to_string(),
        procfs::MountinfoStep::Stopped(reason) => format!("stopped:{reason}"),
    }
}

fn oracle_step_text(step: &oracle_read::MountinfoStep) -> String {
    match step {
        oracle_read::MountinfoStep::Complete(text) => format!("complete:{text:?}"),
        oracle_read::MountinfoStep::LegReached => "leg".to_string(),
        oracle_read::MountinfoStep::Stopped(reason) => format!("stopped:{reason}"),
    }
}

#[test]
fn pure_lookups_match_the_oracle() {
    let tables = vec![
        "20 1 8:1 / / rw - ext4 /dev/sda rw\n21 1 8:2 / /data rw - ext4 /dev/sdb ro\n".to_string(),
        String::new(),
        "garbage\n".to_string(),
        "21 1 8:2 / /data rw - ext4 /dev/sdb\n".to_string(),
        "30 1 0:26 / /run rw - tmpfs tmpfs rw,nosuid\n".to_string(),
        "42 23 0:38 / /mnt/ovl rw,relatime - overlay overlay rw,lowerdir=/a:/b,upperdir=/u,workdir=/w\n".to_string(),
    ];
    let mut rng = Rng(0x51ab_51ab_51ab_51ab);
    let merged_paths = ["/mnt/ovl/sub/file", "/", "/etc", "/mnt/ovl/../x", "/nope"];
    for table in &tables {
        for mnt in [0, 20, 21, 23, 30, 42, 99, u64::MAX] {
            // Finding F1: short matching rows panic identically on both
            // sides (eager `then_some`); compare panic-or-value.
            let oracle_out =
                std::panic::catch_unwind(|| oracle_pure::mount_super_options(table, mnt));
            let port_out = std::panic::catch_unwind(|| procfs::mount_super_options(table, mnt));
            match (oracle_out, port_out) {
                (Ok(a), Ok(b)) => assert_eq!(a, b, "super {mnt} in {table:?}"),
                (Err(_), Err(_)) => {}
                (a, b) => panic!("super panic split {mnt} in {table:?}: {a:?} vs {b:?}"),
            }
        }
        for (major, minor) in [(0, 26), (8, 1), (0, 38), (99, 99)] {
            assert_eq!(
                procfs::mount_super_options_for_tmpfs_device(table, major, minor),
                oracle_pure::mount_super_options_for_tmpfs_device(table, major, minor),
                "tmpfs {major}:{minor} in {table:?}"
            );
        }
        for merged in &merged_paths {
            let merged = std::path::Path::new(merged);
            // (The covering-row core is private; the candidate fns below
            // exercise it on every input.)
            assert_eq!(
                procfs::lower_candidates_from_mountinfo(table, merged),
                oracle_pure::lower_candidates_from_mountinfo(table, merged),
                "lowers {merged:?} in {table:?}"
            );
            assert_eq!(
                procfs::lower_rooted_candidates_from_mountinfo(table, merged),
                oracle_pure::lower_rooted_candidates_from_mountinfo(table, merged),
                "rooted {merged:?} in {table:?}"
            );
            assert_eq!(
                procfs::upper_rooted_candidate_from_mountinfo(table, merged),
                oracle_pure::upper_rooted_candidate_from_mountinfo(table, merged),
                "upper {merged:?} in {table:?}"
            );
        }
    }
    // Generated tables × paths.
    for _ in 0..800 {
        let mut table = String::new();
        for _ in 0..rng.below(5) {
            table.push_str(&gen_mountinfo_line(&mut rng));
        }
        if rng.below(4) == 0 {
            table.push_str("not a mountinfo row\n");
        }
        let merged = match rng.below(5) {
            0 => "/mnt/ovl/a/b".to_string(),
            1 => "/".to_string(),
            2 => format!("/mnt/ovl/{}", rng.next() % 7),
            3 => "/mnt/ovl/../escape".to_string(),
            _ => "/elsewhere".to_string(),
        };
        let merged = std::path::Path::new(&merged);
        let mnt = rng.next() % 250;
        let oracle_out = std::panic::catch_unwind(|| oracle_pure::mount_super_options(&table, mnt));
        let port_out = std::panic::catch_unwind(|| procfs::mount_super_options(&table, mnt));
        match (oracle_out, port_out) {
            (Ok(a), Ok(b)) => assert_eq!(a, b, "gen super {mnt} in {table:?}"),
            (Err(_), Err(_)) => {}
            (a, b) => panic!("gen super panic split {mnt} in {table:?}: {a:?} vs {b:?}"),
        }
        assert_eq!(
            procfs::lower_candidates_from_mountinfo(&table, merged),
            oracle_pure::lower_candidates_from_mountinfo(&table, merged),
            "gen lowers {merged:?} in {table:?}"
        );
        assert_eq!(
            procfs::upper_rooted_candidate_from_mountinfo(&table, merged),
            oracle_pure::upper_rooted_candidate_from_mountinfo(&table, merged),
            "gen upper {merged:?} in {table:?}"
        );
    }
    // Super-option stacks through the public candidate fns (the
    // layer-stack core is private; embedding each stack in a table row
    // exercises it identically on both sides).
    for _ in 0..800 {
        let opts = match rng.below(6) {
            0 => "rw,lowerdir=/a:/b,upperdir=/u".to_string(),
            1 => format!("rw,lowerdir+=/l{},lowerdir+=/m", rng.next() % 3),
            2 => "rw,datadir=/d,lowerdir=/a".to_string(),
            3 => "rw,lowerdir=/a::/b".to_string(),
            4 => "rw".to_string(),
            _ => format!("upperdir=,lowerdir=:{}:", rng.next() % 2),
        };
        let table = format!("42 23 0:38 / /m rw - overlay overlay {opts}\n");
        let merged = std::path::Path::new("/m/f");
        assert_eq!(
            procfs::lower_rooted_candidates_from_mountinfo(&table, merged),
            oracle_pure::lower_rooted_candidates_from_mountinfo(&table, merged),
            "lowers {opts:?}"
        );
        assert_eq!(
            procfs::upper_rooted_candidate_from_mountinfo(&table, merged),
            oracle_pure::upper_rooted_candidate_from_mountinfo(&table, merged),
            "upper {opts:?}"
        );
    }
    // Identity pairs.
    for (id, dev) in [
        ("23", "8:1"),
        ("xx", "8:1"),
        ("23", "8"),
        ("23", "x:1"),
        ("", ""),
        ("18446744073709551615", "4294967295:4294967295"),
        ("23", "8:4294967296"),
    ] {
        assert_eq!(
            procfs::mount_identity_pair(id, dev).map(|pair| (
                pair.mount_id,
                pair.dev_major,
                pair.dev_minor
            )),
            oracle_pure::parse_mount_identity(id, dev),
            "pair {id:?} {dev:?}"
        );
    }
}

#[test]
fn unescape_shapes_match_including_the_overflow_edge() {
    let mut inputs = vec![
        "a\\040b".to_string(),
        "a\\011b".to_string(),
        "a\\012b".to_string(),
        "a\\134b".to_string(),
        "\\055".to_string(),
        "a\\1b".to_string(),
        "\\".to_string(),
        "\\12".to_string(),
        "\\1234".to_string(),
        "/plain".to_string(),
        "\\134040".to_string(),
        "\\040\\040".to_string(),
        // Finding F2: triplets at/above \400 overflow the u8
        // accumulator (debug panic / release wrap) on both sides.
        "\\400".to_string(),
        "\\777".to_string(),
        "\\888".to_string(),
    ];
    let mut rng = Rng(0x2468_1357_9bdf_acea);
    for _ in 0..3000 {
        let mut field = String::new();
        for _ in 0..rng.below(12) {
            field.push(['\\', '0', '1', '4', '7', '8', '/', 'a', ' '][rng.below(9)]);
        }
        inputs.push(field);
    }
    for field in &inputs {
        assert_eq!(
            procfs::unescape_field(field),
            oracle_pure::unescape_mountinfo_field(field),
            "field {field:?}"
        );
        // The octal shape shares the u8-overflow edge: triplets at/above
        // \400 panic in debug builds on both sides identically.
        let oracle_out = std::panic::catch_unwind(|| oracle_pure::unescape_mountinfo(field));
        let port_out = std::panic::catch_unwind(|| procfs::unescape_octal(field));
        match (oracle_out, port_out) {
            (Ok(a), Ok(b)) => assert_eq!(a, b, "octal {field:?}"),
            (Err(_), Err(_)) => {}
            (a, b) => panic!("panic split on {field:?}: {a:?} vs {b:?}"),
        }
    }
}

#[test]
fn resumable_reads_match_the_oracle_pass_by_pass() {
    let row = "23 1 8:1 / / rw - ext4 /dev/sda1 rw\n";
    let mut tables: Vec<Vec<u8>> = vec![
        row.as_bytes().repeat(3),
        row.as_bytes().to_vec(),
        Vec::new(),
        b"partial without newline".to_vec(),
        row.as_bytes().repeat(200),
        // Multi-byte sequences (some split across chunk edges below).
        "23 1 8:1 / /mnt/caf\u{e9} rw - ext4 /dev/sda rw\n"
            .as_bytes()
            .repeat(70),
        vec![0xFF, b'\n'],
        vec![0xE2, 0x82],
    ];
    if let Ok(live) = std::fs::read("/proc/self/mountinfo") {
        tables.push(live);
    }
    let mut rng = Rng(0x3c3c_3c3c_3c3c_3c3c);
    let mut cases = 0u32;
    for table in &tables {
        for _ in 0..40 {
            let chunk = [0, 1, 7, 64, 1024 * 1024][rng.below(5)];
            let script = gen_script(&mut rng);
            let deadline_after = [None, Some(0), Some(1), Some(5)][rng.below(4)];
            let deadline_reason = [
                oracle_read::SCAN_DEADLINE_REASON,
                "scripted terminal deadline",
            ][rng.below(2)];

            // One-shot.
            let mut oracle_budget = script.clone();
            let mut oracle_deadline_after = deadline_after;
            let oracle_out = oracle_read::read_mountinfo_with(
                &table[..],
                &mut oracle_budget,
                chunk,
                |_: &mut oracle_read::FakeBudget| match oracle_deadline_after {
                    Some(0) => Some(deadline_reason),
                    Some(n) => {
                        oracle_deadline_after = Some(n - 1);
                        None
                    }
                    None => None,
                },
            );
            let mut port_budget = Adapter {
                inner: script.clone(),
                deadline_after,
                deadline_reason,
            };
            let port_out =
                procfs::read_mountinfo_with(&table[..], &mut port_budget, chunk, Adapter::deadline);
            match (oracle_out, port_out) {
                (Ok(a), Ok(b)) => assert_eq!(a, b, "oneshot bytes case {cases}"),
                (Err(a), Err(b)) => assert_eq!(a, b.to_string(), "oneshot err case {cases}"),
                (a, b) => panic!("oneshot split case {cases}: {a:?} vs {b:?}"),
            }
            assert_eq!(
                oracle_budget.spent, port_budget.inner.spent,
                "oneshot spend {cases}"
            );
            assert_eq!(
                oracle_budget.recorded, port_budget.inner.recorded,
                "oneshot io {cases}"
            );
            assert_eq!(
                oracle_budget.scan_stop, port_budget.inner.scan_stop,
                "oneshot stop latch {cases}"
            );

            // Resumable, up to three passes over a continued reader.
            let mut oracle_progress = oracle_read::MountinfoProgress::default();
            let mut port_progress = procfs::MountinfoProgress::default();
            let mut oracle_reader: &[u8] = &table[..];
            let mut port_reader: &[u8] = &table[..];
            for pass in 0..3 {
                let pass_script = if pass == 0 {
                    script.clone()
                } else {
                    gen_script(&mut rng)
                };
                let mut oracle_budget = pass_script.clone();
                let mut oracle_deadline_after = deadline_after;
                let oracle_out = oracle_read::read_mountinfo_resumable_with(
                    &mut oracle_reader,
                    &mut oracle_budget,
                    chunk,
                    |_: &mut oracle_read::FakeBudget| match oracle_deadline_after {
                        Some(0) => Some(deadline_reason),
                        Some(n) => {
                            oracle_deadline_after = Some(n - 1);
                            None
                        }
                        None => None,
                    },
                    &mut oracle_progress,
                );
                let mut port_budget = Adapter {
                    inner: pass_script,
                    deadline_after,
                    deadline_reason,
                };
                let port_out = procfs::read_mountinfo_resumable_with(
                    &mut port_reader,
                    &mut port_budget,
                    chunk,
                    Adapter::deadline,
                    &mut port_progress,
                );
                match (oracle_out, port_out) {
                    (Ok(a), Ok(b)) => assert_eq!(
                        oracle_step_text(&a),
                        step_text(&b),
                        "resume step case {cases} pass {pass}"
                    ),
                    (Err(a), Err(b)) => assert_eq!(a, b.to_string(), "resume err {cases}/{pass}"),
                    (a, b) => panic!("resume split {cases}/{pass}: {a:?} vs {b:?}"),
                }
                assert_eq!(
                    oracle_budget.spent, port_budget.inner.spent,
                    "resume spend {cases}/{pass}"
                );
                assert_eq!(
                    oracle_progress.bytes_read(),
                    port_progress.bytes_read(),
                    "resume bytes {cases}/{pass}"
                );
                assert_eq!(
                    oracle_progress.held_bytes(),
                    port_progress.held_bytes(),
                    "resume held {cases}/{pass}"
                );
                // All three passes always run: after a Complete both
                // sides just re-complete over the exhausted reader, and
                // after an error both sides fail the same way again, so
                // every pass outcome stays comparable.
            }
            cases += 1;
        }
    }
}

#[test]
fn shared_constants_match() {
    assert_eq!(oracle_read::READ_CHUNK, procfs::MOUNTINFO_READ_CHUNK);
    assert_eq!(
        oracle_read::MAX_MOUNTINFO_BYTES,
        procfs::MAX_MOUNTINFO_BYTES
    );
    assert_eq!(
        oracle_read::MAX_MOUNTINFO_ENTRIES,
        procfs::MAX_MOUNTINFO_ENTRIES
    );
    assert_eq!(oracle_read::MOUNTINFO_STRIDE, procfs::MOUNTINFO_STRIDE);
    assert_eq!(
        oracle_read::MOUNTINFO_BYTE_STRIDE,
        procfs::MOUNTINFO_BYTE_STRIDE
    );
    assert_eq!(
        oracle_read::MOUNTINFO_CEILING_REASON,
        procfs::MOUNTINFO_CEILING_REASON
    );
    assert_eq!(
        oracle_read::MOUNTINFO_ENTRY_CEILING_REASON,
        procfs::MOUNTINFO_ENTRY_CEILING_REASON
    );
    assert_eq!(
        oracle_read::SCAN_DEADLINE_REASON,
        procfs::MOUNTINFO_DEADLINE_STOP
    );
    assert_eq!(oracle_read::IO_CEILING_REASON, procfs::MOUNTINFO_IO_STOP);
    assert_eq!(
        oracle_read::WORK_CEILING_REASON,
        procfs::MOUNTINFO_WORK_STOP
    );
}
