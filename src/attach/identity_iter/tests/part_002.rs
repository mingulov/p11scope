
#[test]
fn conflicting_anchor_repeats_downgrade_the_slot() {
    let empty_scope = BTreeSet::new();
    let anchor = anchor_expect(&empty_scope);
    let bytes = [
        record(KIND_ANCHOR, 0, 0, 0, ANCHOR_OK, 7).to_vec(),
        record(KIND_ANCHOR, 0, 0, 0, ANCHOR_FULL, 7).to_vec(),
        end(7).to_vec(),
    ]
    .concat();
    let run = parse(&bytes, &anchor).expect("anchor conflict is per-key, not run failure");
    assert_eq!(run.anchors.get(&0), Some(&AnchorOutcome::BadShape));
}

/// Independent little-endian decoders for the oracle and the
/// correspondence check. Deliberately NOT shared with the production
/// `u16_at`/`u32_at`/`u64_at` above (shift-OR instead of
/// `from_le_bytes`): a byte-order defect in one implementation cannot
/// hide inside agreement with the other, and the known-answer test
/// below pins both against literals.
fn oracle_u16_at(record: &[u8], at: usize) -> u16 {
    (record[at] as u16) | ((record[at + 1] as u16) << 8)
}

fn oracle_u32_at(record: &[u8], at: usize) -> u32 {
    (record[at] as u32)
        | ((record[at + 1] as u32) << 8)
        | ((record[at + 2] as u32) << 16)
        | ((record[at + 3] as u32) << 24)
}

fn oracle_u64_at(record: &[u8], at: usize) -> u64 {
    (record[at] as u64)
        | ((record[at + 1] as u64) << 8)
        | ((record[at + 2] as u64) << 16)
        | ((record[at + 3] as u64) << 24)
        | ((record[at + 4] as u64) << 32)
        | ((record[at + 5] as u64) << 40)
        | ((record[at + 6] as u64) << 48)
        | ((record[at + 7] as u64) << 56)
}

/// Both decoder implementations agree with known answers: byte order
/// is pinned against literals, so a byte-swap defect in either one
/// (the round-2 oracle finding) fails here instead of hiding inside
/// oracle agreement.
#[test]
fn decoders_match_known_answers() {
    let bytes: Vec<u8> = (1u8..=32).collect();
    assert_eq!(u16_at(&bytes, 0), 0x0201);
    assert_eq!(oracle_u16_at(&bytes, 0), 0x0201);
    assert_eq!(u32_at(&bytes, 0), 0x0403_0201);
    assert_eq!(oracle_u32_at(&bytes, 0), 0x0403_0201);
    assert_eq!(u64_at(&bytes, 0), 0x0807_0605_0403_0201);
    assert_eq!(oracle_u64_at(&bytes, 0), 0x0807_0605_0403_0201);
    // The finding's distinguisher: bytes 4/5 (05 06 here) land in the
    // 0x0000_0605_0000_0000 position, never swapped.
    assert_eq!(u64_at(&bytes, 0) & 0xFFFF_0000_0000, 0x0605_0000_0000);
    assert_eq!(
        oracle_u64_at(&bytes, 0) & 0xFFFF_0000_0000,
        0x0605_0000_0000
    );
    // Unaligned offsets too.
    assert_eq!(u32_at(&bytes, 5), 0x0908_0706);
    assert_eq!(oracle_u32_at(&bytes, 5), 0x0908_0706);
    assert_eq!(u64_at(&bytes, 8), 0x100F_0E0D_0C0B_0A09);
    assert_eq!(oracle_u64_at(&bytes, 8), 0x100F_0E0D_0C0B_0A09);
}

/// The two decoder implementations agree on random inputs at every
/// valid offset, so they cannot silently diverge.
#[test]
fn decoder_implementations_agree() {
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..200 {
        let mut bytes = vec![0u8; 32];
        for slot in &mut bytes {
            *slot = (next() & 0xFF) as u8;
        }
        for at in 0..=30 {
            assert_eq!(u16_at(&bytes, at), oracle_u16_at(&bytes, at), "u16 at {at}");
        }
        for at in 0..=28 {
            assert_eq!(u32_at(&bytes, at), oracle_u32_at(&bytes, at), "u32 at {at}");
        }
        for at in 0..=24 {
            assert_eq!(u64_at(&bytes, at), oracle_u64_at(&bytes, at), "u64 at {at}");
        }
    }
}

/// Independent oracle: accept/reject re-derived from the contract,
/// never by calling [`parse`], and decoded with the independent
/// `oracle_*` readers above — never the production `u*_at` ones.
/// Every byte-flip and randomized mutation below must agree with it —
/// that turns "parse compares with itself" into "parse agrees with an
/// independent decision procedure". (Kept in sync with `parse` by
/// construction: any rule change must update both, and the agreement
/// tests fail otherwise.)
fn oracle_accepts(bytes: &[u8], expect: &Expect) -> bool {
    if expect.slots > ANCHOR_SLOTS {
        return false;
    }
    if expect.generation > u64::from(u32::MAX) {
        return false;
    }
    if !bytes.len().is_multiple_of(RECORD_LEN) || bytes.is_empty() {
        return false;
    }
    let records = bytes.len() / RECORD_LEN;
    // The tail must be a zero-payload END; any other END position dies
    // in the walk below.
    let tail = &bytes[(records - 1) * RECORD_LEN..records * RECORD_LEN];
    if tail[3] != KIND_END
        || oracle_u32_at(tail, 4) != 0
        || oracle_u64_at(tail, 8) != 0
        || oracle_u64_at(tail, 16) != 0
        || oracle_u32_at(tail, 24) != 0
    {
        return false;
    }
    let want_gen = expect.generation as u32;
    let mut last_tgid: Option<u32> = None;
    let mut only_tgid: Option<u32> = None;
    // In-range anchor outcomes collapse into `anchors`; out-of-range
    // BAD_SHAPE diagnostics report separately (mirrors `parse`).
    let mut raw_anchor: Vec<(u32, AnchorOutcome)> = Vec::new();
    for index in 0..records {
        let record = &bytes[index * RECORD_LEN..(index + 1) * RECORD_LEN];
        if oracle_u16_at(record, 0) != RECORD_MAGIC || record[2] != RECORD_VERSION {
            return false;
        }
        if oracle_u32_at(record, 28) != want_gen {
            return false;
        }
        let a = oracle_u32_at(record, 4);
        let start = oracle_u64_at(record, 8);
        let end = oracle_u64_at(record, 16);
        let verdict = oracle_u32_at(record, 24);
        match record[3] {
            KIND_END => {
                if index != records - 1 {
                    return false;
                }
            }
            KIND_VMA => {
                if !matches!(expect.run, RunKind::Target) {
                    return false;
                }
                if start >= end || start & (PAGE_GRANULE - 1) != 0 || end & (PAGE_GRANULE - 1) != 0
                {
                    return false;
                }
                if start >= POINTER_GUARD || end >= POINTER_GUARD {
                    return false;
                }
                if verdict != VERDICT_NONE && verdict >= expect.slots {
                    return false;
                }
                if !expect.scope.contains(&a) {
                    return false;
                }
                match expect.mode {
                    RunMode::WholeSystem => {
                        if last_tgid.is_some_and(|last| a < last) {
                            return false;
                        }
                        last_tgid = Some(a);
                    }
                    RunMode::PerPid => match only_tgid {
                        None => only_tgid = Some(a),
                        Some(first) if first == a => {}
                        Some(_) => return false,
                    },
                }
            }
            KIND_ANCHOR => {
                if !matches!(expect.run, RunKind::Anchor) {
                    return false;
                }
                if start >= POINTER_GUARD || end >= POINTER_GUARD {
                    return false;
                }
                let outcome = match verdict {
                    ANCHOR_OK => {
                        (start == 0 && end == 0 && a < expect.slots).then_some(AnchorOutcome::Ok)
                    }
                    ANCHOR_DUP => (end == 0 && a < expect.slots && start < u64::from(expect.slots))
                        .then_some(AnchorOutcome::Dup(start as u32)),
                    ANCHOR_FULL => {
                        (start == 0 && end == 0 && a < expect.slots).then_some(AnchorOutcome::Full)
                    }
                    ANCHOR_BAD_SHAPE => (start == 0 && end == 0).then_some(AnchorOutcome::BadShape),
                    ANCHOR_CONFLICT => (start == 0 && end == 0 && a < expect.slots)
                        .then_some(AnchorOutcome::Conflict),
                    _ => None,
                };
                match outcome {
                    Some(mapped) => {
                        // Out-of-range shape diagnostics bypass the
                        // slot namespace exactly like `parse` routes.
                        if mapped != AnchorOutcome::BadShape || a < expect.slots {
                            raw_anchor.push((a, mapped));
                        }
                    }
                    None => return false,
                }
            }
            _ => return false,
        }
    }
    // Alias validation after all conflicts, mirroring `parse`.
    if matches!(expect.run, RunKind::Anchor) && oracle_collapsed_anchors(&raw_anchor).is_none() {
        return false;
    }
    true
}

/// Test-side alias collapse + resolution (shared by the oracle and
/// the correspondence check; independent of `resolve_anchor_root`):
/// collapse each slot's raw outcomes (mixed repeats downgrade), then
/// resolve every `Dup` to its installed root. `None` rejects the run:
/// self-reference, cycles, and missing/failed destinations.
fn oracle_collapsed_anchors(raw: &[(u32, AnchorOutcome)]) -> Option<BTreeMap<u32, AnchorOutcome>> {
    let mut per_slot: BTreeMap<u32, Vec<AnchorOutcome>> = BTreeMap::new();
    for (slot, outcome) in raw {
        per_slot.entry(*slot).or_default().push(*outcome);
    }
    let mut collapsed = BTreeMap::new();
    for (slot, outcomes) in &per_slot {
        let first = outcomes[0];
        if outcomes.iter().all(|one| *one == first) {
            collapsed.insert(*slot, first);
        } else {
            collapsed.insert(*slot, AnchorOutcome::BadShape);
        }
    }
    let slots: Vec<u32> = collapsed.keys().copied().collect();
    for slot in slots {
        if !matches!(collapsed[&slot], AnchorOutcome::Dup(_)) {
            continue;
        }
        let mut visited = Vec::new();
        let mut at = slot;
        let root = loop {
            if visited.contains(&at) || visited.len() > collapsed.len() {
                return None;
            }
            visited.push(at);
            match collapsed.get(&at) {
                Some(AnchorOutcome::Dup(next)) => {
                    if *next == at {
                        return None;
                    }
                    at = *next;
                }
                Some(AnchorOutcome::Ok) => break at,
                _ => return None,
            }
        };
        collapsed.insert(slot, AnchorOutcome::Dup(root));
    }
    Some(collapsed)
}

/// Correspondence check: an accepted `Run` must match the raw bytes it
/// was parsed from — every parsed entry traces to raw record(s) with
/// the correctly-mapped verdict, demotions trace to genuine raw
/// conflicts, and nothing is invented. Never calls [`parse`], and
/// decodes with the independent `oracle_*` readers (so a production
/// decoder defect shows up as parsed-vs-raw mismatch, not agreement).
fn assert_run_matches_bytes(bytes: &[u8], expect: &Expect, run: &Run) {
    let records = bytes.len() / RECORD_LEN;
    let mut raw_vma: Vec<(u32, u64, u64, TargetVerdict)> = Vec::new();
    let mut raw_anchor: Vec<(u32, AnchorOutcome)> = Vec::new();
    for index in 0..records {
        let record = &bytes[index * RECORD_LEN..(index + 1) * RECORD_LEN];
        let a = oracle_u32_at(record, 4);
        let start = oracle_u64_at(record, 8);
        let end = oracle_u64_at(record, 16);
        let verdict = oracle_u32_at(record, 24);
        match record[3] {
            KIND_VMA => {
                let mapped = if verdict == VERDICT_NONE {
                    TargetVerdict::Unmatched
                } else {
                    TargetVerdict::Slot(verdict)
                };
                raw_vma.push((a, start, end, mapped));
            }
            KIND_ANCHOR => {
                let mapped = match verdict {
                    ANCHOR_OK => AnchorOutcome::Ok,
                    ANCHOR_DUP => AnchorOutcome::Dup(start as u32),
                    ANCHOR_FULL => AnchorOutcome::Full,
                    ANCHOR_BAD_SHAPE => AnchorOutcome::BadShape,
                    _ => AnchorOutcome::Conflict,
                };
                raw_anchor.push((a, mapped));
            }
            _ => {}
        }
    }
    match expect.run {
        RunKind::Target => {
            assert!(
                run.anchors.is_empty(),
                "target runs carry no anchor outcomes"
            );
            assert!(
                run.outer_bad_shape.is_empty(),
                "target runs carry no anchor diagnostics"
            );
            // Every parsed entry traces to identical raw record(s), and
            // no raw record for a kept pid disagrees with it.
            for (pid, ranges) in &run.by_pid {
                assert!(
                    !run.demoted_pids.contains(pid),
                    "kept pid {pid} must not be demoted"
                );
                for (range, verdict) in ranges {
                    let mut sources = 0;
                    for (a, start, end, mapped) in &raw_vma {
                        if a == pid && (*start, *end) == *range {
                            assert_eq!(
                                mapped, verdict,
                                "parsed verdict for {pid}:{range:?} must match its raw records"
                            );
                            sources += 1;
                        }
                    }
                    assert!(sources > 0, "parsed {pid}:{range:?} invents no raw record");
                }
            }
            // Every demotion traces to a genuine raw conflict, and every
            // raw record is either reflected or its pid demoted.
            for pid in &run.demoted_pids {
                assert!(
                    !run.by_pid.contains_key(pid),
                    "demoted pid {pid} keeps no records"
                );
                let mut conflict = false;
                for i in 0..raw_vma.len() {
                    for j in 0..raw_vma.len() {
                        if raw_vma[i].0 == *pid
                            && raw_vma[j].0 == *pid
                            && (raw_vma[i].1, raw_vma[i].2) == (raw_vma[j].1, raw_vma[j].2)
                            && raw_vma[i].3 != raw_vma[j].3
                        {
                            conflict = true;
                        }
                    }
                }
                assert!(conflict, "demoted pid {pid} needs a genuine raw conflict");
            }
            for (a, start, end, mapped) in &raw_vma {
                if run.demoted_pids.contains(a) {
                    continue;
                }
                assert_eq!(
                    run.by_pid
                        .get(a)
                        .and_then(|ranges| ranges.get(&(*start, *end))),
                    Some(mapped),
                    "raw record {a}:({start}, {end}) must be reflected when kept"
                );
            }
        }
        RunKind::Anchor => {
            assert!(
                run.by_pid.is_empty(),
                "anchor runs carry no target verdicts"
            );
            assert!(run.demoted_pids.is_empty(), "anchor runs demote nothing");
            let mut in_range = Vec::new();
            let mut outer = BTreeSet::new();
            for (slot, outcome) in &raw_anchor {
                if *outcome == AnchorOutcome::BadShape && *slot >= expect.slots {
                    outer.insert(*slot);
                } else {
                    in_range.push((*slot, *outcome));
                }
            }
            let expected =
                oracle_collapsed_anchors(&in_range).expect("accepted runs collapse and resolve");
            assert_eq!(
                run.anchors, expected,
                "parsed anchors must equal collapsed+resolved raw outcomes"
            );
            assert_eq!(
                run.outer_bad_shape, outer,
                "parsed outer diagnostics must match out-of-range raw records"
            );
        }
    }
}

/// The design's byte-flip property, stated precisely. The literal "same
/// `Run` or `Invalid`" holds for the END-only stream: it carries no
/// payload byte whose flip stays valid, so this test pins all 32 × 255
/// flips exhaustively. Payload streams cannot satisfy the literal form
/// (an in-range verdict flip yields a *different* valid `Run`), so the
/// companion test below pins no-panic plus determinism there instead.
/// Both tests additionally pin oracle agreement plus parsed-bytes
/// correspondence on every flip.
#[test]
fn every_byte_flip_of_end_only_is_same_or_invalid() {
    let scope = BTreeSet::new();
    let expect = target_expect(&scope);
    let bytes = end(7).to_vec();
    let baseline = parse(&bytes, &expect).expect("END-only parses");
    let mut same = 0u32;
    let mut invalid = 0u32;
    for at in 0..bytes.len() {
        for value in 0..=255u8 {
            if value == bytes[at] {
                continue;
            }
            let mut flipped = bytes.clone();
            flipped[at] = value;
            match parse(&flipped, &expect) {
                Ok(run) => {
                    assert_eq!(
                        run, baseline,
                        "flip at {at} to {value:#x} must not change the run"
                    );
                    assert!(
                        oracle_accepts(&flipped, &expect),
                        "oracle must agree: flip at {at} to {value:#x} accepted"
                    );
                    assert_run_matches_bytes(&flipped, &expect, &run);
                    same += 1;
                }
                Err(_) => {
                    assert!(
                        !oracle_accepts(&flipped, &expect),
                        "oracle must agree: flip at {at} to {value:#x} rejected"
                    );
                    invalid += 1;
                }
            }
        }
    }
    assert_eq!(same + invalid, 32 * 255);
    assert!(invalid > 0, "flips must invalidate sometimes");
}

/// Payload-stream flips never panic and parse deterministically: any two
/// parses of the same flipped bytes agree. Every flip additionally pins
/// oracle agreement (rejection assertions for structural mutations via
/// the independent decision procedure) plus parsed-bytes correspondence
/// for accepted streams.
#[test]
fn every_byte_flip_of_payload_streams_is_panic_free_and_deterministic() {
    let scope: BTreeSet<u32> = [100, 200].into_iter().collect();
    let target = target_expect(&scope);
    let target_bytes = [
        record(KIND_VMA, 100, 0x1000, 0x2000, 3, 7).to_vec(),
        record(KIND_VMA, 200, 0x5000, 0x6000, VERDICT_NONE, 7).to_vec(),
        end(7).to_vec(),
    ]
    .concat();
    let empty_scope = BTreeSet::new();
    let anchor = anchor_expect(&empty_scope);
    let anchor_bytes = [
        record(KIND_ANCHOR, 0, 0, 0, ANCHOR_OK, 7).to_vec(),
        record(KIND_ANCHOR, 3, 0, 0, ANCHOR_BAD_SHAPE, 7).to_vec(),
        end(7).to_vec(),
    ]
    .concat();
    for (bytes, expect) in [(&target_bytes, &target), (&anchor_bytes, &anchor)] {
        for at in 0..bytes.len() {
            for value in 0..=255u8 {
                if value == bytes[at] {
                    continue;
                }
                let mut flipped = bytes.clone();
                flipped[at] = value;
                let first = parse(&flipped, expect);
                let second = parse(&flipped, expect);
                assert_eq!(
                    first, second,
                    "flip at {at} to {value:#x} parses deterministically"
                );
                assert_eq!(
                    first.is_ok(),
                    oracle_accepts(&flipped, expect),
                    "flip at {at} to {value:#x} must agree with the oracle"
                );
                if let Ok(run) = first {
                    assert_run_matches_bytes(&flipped, expect, &run);
                }
            }
        }
    }
}

/// Randomized mutations never panic, and every outcome agrees with
/// the oracle (accepted streams additionally match their raw bytes).
#[test]
fn randomized_mutations_never_panic() {
    // Small xorshift; deterministic seed, no RNG dependency.
    let mut state = 0x243F_6A88_85A3_0B09u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let scope: BTreeSet<u32> = [100].into_iter().collect();
    let expect = target_expect(&scope);
    let seed = [
        record(KIND_VMA, 100, 0x1000, 0x9000, 2, 7).to_vec(),
        record(KIND_VMA, 100, 0xA000, 0xB000, VERDICT_NONE, 7).to_vec(),
        end(7).to_vec(),
    ]
    .concat();
    for _ in 0..5_000 {
        let mut bytes = seed.clone();
        let flips = 1 + (next() % 5) as usize;
        for _ in 0..flips {
            let at = (next() % bytes.len() as u64) as usize;
            bytes[at] = (next() & 0xFF) as u8;
        }
        let parsed = parse(&bytes, &expect);
        assert_eq!(
            parsed.is_ok(),
            oracle_accepts(&bytes, &expect),
            "randomized mutation must agree with the oracle"
        );
        if let Ok(run) = parsed {
            assert_run_matches_bytes(&bytes, &expect, &run);
        }
    }
    // Truncated and overlong inputs too.
    for len in 0..seed.len() + 64 {
        let cut = &seed[..len.min(seed.len())];
        assert_eq!(
            parse(cut, &expect).is_ok(),
            oracle_accepts(cut, &expect),
            "truncation to {len} bytes must agree with the oracle"
        );
        let mut long = seed.clone();
        long.extend(std::iter::repeat_n(0xA5, len.saturating_sub(seed.len())));
        assert_eq!(
            parse(&long, &expect).is_ok(),
            oracle_accepts(&long, &expect),
            "extension to {} bytes must agree with the oracle",
            long.len()
        );
    }
}

fn pipe() -> (OwnedFd, OwnedFd) {
    let mut fds = [0; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0, "pipe()");
    // SAFETY: `pipe()` returned two new owned fds.
    unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
}

fn write_all(fd: BorrowedFd<'_>, mut bytes: &[u8]) {
    while !bytes.is_empty() {
        // SAFETY: `write()` reads at most `bytes.len()` bytes from `bytes`.
        let wrote = unsafe { libc::write(fd.as_raw_fd(), bytes.as_ptr().cast(), bytes.len()) };
        assert!(wrote > 0, "pipe write");
        bytes = &bytes[wrote as usize..];
    }
}

#[test]
fn reader_drains_chunks_to_eof() {
    let (read_end, write_end) = pipe();
    let payload = [
        record(KIND_VMA, 100, 0x1000, 0x2000, 3, 7).to_vec(),
        end(7).to_vec(),
    ]
    .concat();
    write_all(write_end.as_fd(), &payload[..40]);
    write_all(write_end.as_fd(), &payload[40..]);
    drop(write_end);
    let out = read_run(
        read_end.as_fd(),
        Instant::now() + Duration::from_secs(60),
        1 << 20,
    )
    .expect("drain to EOF");
    assert_eq!(out, payload);
}

#[test]
fn reader_treats_eagain_as_retry_not_eof() {
    let (read_end, write_end) = pipe();
    // Nonblocking read end: empty reads fail `EAGAIN` until the writer
    // delivers, then EOF when the writer closes.
    let flags = unsafe { libc::fcntl(read_end.as_raw_fd(), libc::F_GETFL) };
    assert!(flags >= 0, "getfl");
    assert_eq!(
        unsafe {
            libc::fcntl(
                read_end.as_raw_fd(),
                libc::F_SETFL,
                flags | libc::O_NONBLOCK,
            )
        },
        0,
        "nonblock"
    );
    let payload = [
        record(KIND_VMA, 100, 0x1000, 0x2000, VERDICT_NONE, 7).to_vec(),
        end(7).to_vec(),
    ]
    .concat();
    let writer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(20));
        write_all(write_end.as_fd(), &payload);
    });
    let out = read_run(
        read_end.as_fd(),
        Instant::now() + Duration::from_secs(10),
        1 << 20,
    )
    .expect("EAGAIN must retry until data, not return EOF early");
    writer.join().expect("writer thread");
    assert_eq!(out.len(), 2 * RECORD_LEN);
}

/// EOF arriving after the deadline must fail, not succeed: the
/// blocking read below sleeps past the deadline (uninterruptible) and
/// then delivers EOF with no data. The reader must reject the
/// overdue empty result instead of returning `Ok`.
#[test]
fn reader_eof_after_deadline_is_rejected() {
    let (read_end, write_end) = pipe();
    let deadline = Instant::now() + Duration::from_millis(50);
    let writer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        drop(write_end);
    });
    assert_eq!(
        read_run(read_end.as_fd(), deadline, 1 << 20),
        Err(ReadError::Deadline),
        "EOF past the deadline must fail the run"
    );
    writer.join().expect("writer thread");
}

#[test]
fn reader_deadline_and_cap_fail_closed() {
    let (read_end, write_end) = pipe();
    let flags = unsafe { libc::fcntl(read_end.as_raw_fd(), libc::F_GETFL) };
    assert_eq!(
        unsafe {
            libc::fcntl(
                read_end.as_raw_fd(),
                libc::F_SETFL,
                flags | libc::O_NONBLOCK,
            )
        },
        0,
        "nonblock"
    );
    // No writer activity: EAGAIN spins until the (already past) deadline.
    let _held = write_end;
    assert_eq!(
        read_run(read_end.as_fd(), Instant::now(), 1 << 20),
        Err(ReadError::Deadline)
    );
    // A future deadline is reached through repeated retries, not just
    // observed already-expired: the spin below must terminate at the
    // deadline with no data delivered.
    let (read_end, write_end) = pipe();
    let flags = unsafe { libc::fcntl(read_end.as_raw_fd(), libc::F_GETFL) };
    assert_eq!(
        unsafe {
            libc::fcntl(
                read_end.as_raw_fd(),
                libc::F_SETFL,
                flags | libc::O_NONBLOCK,
            )
        },
        0,
        "nonblock"
    );
    let _held = write_end;
    let before = Instant::now();
    assert_eq!(
        read_run(
            read_end.as_fd(),
            before + Duration::from_millis(100),
            1 << 20
        ),
        Err(ReadError::Deadline)
    );
    assert!(
        before.elapsed() >= Duration::from_millis(100),
        "the retry spin must last until the deadline"
    );
    // A stream past the cap fails even with a live deadline.
    let (read_end, write_end) = pipe();
    let payload = [end(7).to_vec(), end(7).to_vec()].concat();
    write_all(write_end.as_fd(), &payload);
    drop(write_end);
    assert_eq!(
        read_run(
            read_end.as_fd(),
            Instant::now() + Duration::from_secs(60),
            RECORD_LEN
        ),
        Err(ReadError::TooLarge)
    );
}

/// Scripted reader for `drive_read_run`: yields each outcome in order,
/// filling the chunk on byte outcomes.
fn scripted_read(script: Vec<ScriptOutcome>) -> impl FnMut(&mut [u8]) -> ReadOutcome {
    let mut script = script.into_iter();
    move |buf: &mut [u8]| match script.next().expect("scripted read") {
        ScriptOutcome::Bytes(data) => {
            buf[..data.len()].copy_from_slice(&data);
            ReadOutcome::Bytes(data.len())
        }
        ScriptOutcome::Eof => ReadOutcome::Eof,
        ScriptOutcome::Again => ReadOutcome::Again,
        ScriptOutcome::Intr => ReadOutcome::Intr,
        ScriptOutcome::Errno(errno) => ReadOutcome::Errno(errno),
    }
}

#[derive(Debug, Clone)]
enum ScriptOutcome {
    Bytes(Vec<u8>),
    Eof,
    Again,
    Intr,
    Errno(i32),
}

fn drive_scripted(
    script: Vec<ScriptOutcome>,
    deadline: Instant,
    max_bytes: usize,
) -> (Result<Vec<u8>, ReadError>, u64) {
    let mut chunk = [0u8; READ_BUF_LEN];
    drive_read_run(&mut chunk, &mut scripted_read(script), deadline, max_bytes)
}

/// WU-13 P-C phase 2 reader contract: the loop continues on
/// EAGAIN×3 then EOF, counting exactly three resumptions.
#[test]
fn drive_continues_on_eagain_thrice_then_eof() {
    use ScriptOutcome::*;
    let (result, resumptions) = drive_scripted(
        vec![Again, Again, Again, Eof],
        Instant::now() + Duration::from_secs(60),
        1 << 20,
    );
    assert_eq!(result, Ok(Vec::new()));
    assert_eq!(resumptions, 3);
}

#[test]
fn drive_resumes_intr_without_counting_and_caps_bytes() {
    use ScriptOutcome::*;
    // EINTR resumes silently; bytes accumulate; the cap still bites.
    let (result, resumptions) = drive_scripted(
        vec![Intr, Bytes(vec![1, 2]), Intr, Eof],
        Instant::now() + Duration::from_secs(60),
        1 << 20,
    );
    assert_eq!(result, Ok(vec![1, 2]));
    assert_eq!(resumptions, 0);
    let (result, _) = drive_scripted(
        vec![Bytes(vec![1, 2, 3]), Eof],
        Instant::now() + Duration::from_secs(60),
        2,
    );
    assert_eq!(result, Err(ReadError::TooLarge));
    // Any other errno fails the run outright.
    let (result, resumptions) = drive_scripted(
        vec![Again, Errno(libc::EIO)],
        Instant::now() + Duration::from_secs(60),
        1 << 20,
    );
    assert_eq!(result, Err(ReadError::Errno(libc::EIO)));
    assert_eq!(resumptions, 1);
}

#[test]
fn drive_rejects_overdue_results() {
    use ScriptOutcome::*;
    // An already-past deadline fails before the first read.
    let (result, _) = drive_scripted(vec![Eof], Instant::now(), 1 << 20);
    assert_eq!(result, Err(ReadError::Deadline));
    // Data past the deadline fails too.
    let (result, _) = drive_scripted(vec![Bytes(vec![9]), Eof], Instant::now(), 1 << 20);
    assert_eq!(result, Err(ReadError::Deadline));
}

#[test]
fn counted_reader_counts_live_eagains() {
    use std::os::unix::io::AsRawFd as _;
    // Nonblocking read end: empty reads fail `EAGAIN` until the writer
    // delivers; the count is positive but scheduling-dependent.
    let (read_end, write_end) = pipe();
    let flags = unsafe { libc::fcntl(read_end.as_raw_fd(), libc::F_GETFL) };
    assert!(flags >= 0, "getfl");
    assert_eq!(
        unsafe {
            libc::fcntl(
                read_end.as_raw_fd(),
                libc::F_SETFL,
                flags | libc::O_NONBLOCK,
            )
        },
        0,
        "nonblock"
    );
    let writer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        write_all(write_end.as_fd(), b"xy");
    });
    let (result, resumptions) = read_run_counted(
        read_end.as_fd(),
        Instant::now() + Duration::from_secs(10),
        1 << 20,
    );
    writer.join().expect("writer thread");
    assert_eq!(result.expect("drain").as_slice(), b"xy");
    assert!(resumptions >= 1, "live EAGAINs counted");
}

#[test]
fn uapi_layouts_match_f6() {
    use std::mem::offset_of;
    assert_eq!(size_of::<IterLinkInfo>(), 16);
    assert_eq!(offset_of!(IterLinkInfo, tid), 0);
    assert_eq!(offset_of!(IterLinkInfo, pid), 4);
    assert_eq!(offset_of!(IterLinkInfo, pid_fd), 8);
    assert_eq!(BPF_LINK_CREATE, 28);
    assert_eq!(BPF_ITER_CREATE, 33);
    assert_eq!(BPF_MAP_CREATE, 0);
    assert_eq!(BPF_MAP_UPDATE_ELEM, 2);
    assert_eq!(BPF_MAP_DELETE_ELEM, 3);
    assert_eq!(BPF_OBJ_GET_INFO_BY_FD, 15);
    assert_eq!(BPF_MAP_TYPE_HASH, 1);
    assert_eq!(BPF_MAP_TYPE_ARRAY, 2);
    assert_eq!(BPF_TRACE_ITER, 28);
    assert_eq!(BPF_F_WRONLY, 16);
    assert_eq!(BPF_F_MMAPABLE, 1024);
    assert_eq!(size_of::<LinkCreateAttr>(), 32);
    assert_eq!(offset_of!(LinkCreateAttr, iter_info), 16);
    assert_eq!(offset_of!(LinkCreateAttr, iter_info_len), 24);
    assert_eq!(size_of::<IterCreateAttr>(), 8);
    assert_eq!(size_of::<MapElemAttr>(), 32);
    assert_eq!(offset_of!(MapElemAttr, key), 8);
    assert_eq!(offset_of!(MapElemAttr, value), 16);
    assert_eq!(offset_of!(MapElemAttr, flags), 24);
    assert_eq!(size_of::<ObjGetInfoAttr>(), 16);
    assert_eq!(offset_of!(ObjGetInfoAttr, bpf_fd), 0);
    assert_eq!(offset_of!(ObjGetInfoAttr, info_len), 4);
    assert_eq!(offset_of!(ObjGetInfoAttr, info), 8);
    assert_eq!(size_of::<MapInfoPrefix>(), 24);
    assert_eq!(offset_of!(MapInfoPrefix, key_size), 8);
    assert_eq!(offset_of!(MapInfoPrefix, value_size), 12);
    assert_eq!(offset_of!(MapInfoPrefix, max_entries), 16);
    assert_eq!(offset_of!(MapInfoPrefix, map_flags), 20);
    // The syscall number comes from libc, not a hardcoded copy.
    assert_eq!(libc::SYS_bpf as u32, 321);
}
