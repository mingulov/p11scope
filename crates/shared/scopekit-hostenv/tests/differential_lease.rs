//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Differential tests: `scopekit_hostenv::lease` against the CURRENT
//! in-tree implementation at base `85a4fb307` (blob-identical at
//! `810cadbdb`).
//!
//! The lease ledger is `pub(crate)`, so scripted op programs are RECORDED
//! from in-tree code by `scripts/record-parity.sh` (`tests/data/lease.txt`):
//! every step records its result plus the full 14-field snapshot. These
//! tests replay the same programs through the crate and assert identical
//! results and snapshots. The immediate-envelope floor is derived from
//! behavior on both sides, not transcribed. No frozen copies remain.

use scopekit_hostenv::lease as port;

#[path = "support/mod.rs"]
mod support;

use support::{field, fields, lines, parse_usize, split_case};

/// Parse one `LEASE ops=... => ...` line into ops and per-step
/// (result, snapshot) pairs. Panics on malformed lines (loudly: a
/// corrupt corpus must fail, never skip).
fn parse_program(line: &str) -> (Vec<String>, Vec<(String, port::LeaseSnapshot)>) {
    let (tag, input, out) = split_case(line);
    assert_eq!(tag, "LEASE");
    let ops: Vec<String> = field(&fields(input), "ops")
        .split(';')
        .map(str::to_string)
        .collect();
    let mut steps = Vec::new();
    for step in out.split(';') {
        let (result, snap) = step.split_once('|').expect("result|snap shape");
        let nums: Vec<usize> = snap.split(',').map(parse_usize).collect();
        assert_eq!(nums.len(), 14, "14-field snapshot");
        assert!(nums[13] <= 1, "census flag is a bit");
        steps.push((
            result.to_string(),
            port::LeaseSnapshot {
                used: [nums[0], nums[1], nums[2], nums[3]],
                peak: [nums[4], nums[5], nums[6], nums[7]],
                peak_total: nums[8],
                peak_allowance: nums[9],
                examined: nums[10],
                peak_examined: nums[11],
                examined_limit: nums[12],
                census_complete: nums[13] == 1,
            },
        ));
    }
    assert_eq!(ops.len(), steps.len(), "ops match steps");
    (ops, steps)
}

fn policy(h: usize, w: usize, r: usize, imm: usize) -> port::LeasePolicy {
    port::LeasePolicy {
        headroom: h,
        workers: w,
        retained: r,
        immediate_fds: imm,
    }
}

fn parse_triple(s: &str) -> (usize, usize, usize) {
    let parts: Vec<&str> = s.split(',').collect();
    assert_eq!(parts.len(), 3, "h,w,r triple");
    (
        parse_usize(parts[0]),
        parse_usize(parts[1]),
        parse_usize(parts[2]),
    )
}

#[test]
fn recorded_envelope_matches_derived_floor() {
    let mut flip = None;
    for line in lines("lease.txt") {
        if let Some(rest) = line.strip_prefix("ENVELOPE flip=") {
            flip = Some(parse_usize(rest));
        }
    }
    let recorded = flip.expect("recorded ENVELOPE line");
    // Pin the known value loudly (an in-tree change must fail here, not
    // silently re-baseline), then derive the port's flip the same way
    // the recorder derived the in-tree one.
    assert_eq!(recorded, 3, "immediate floor still 3");
    let mut derived = usize::MAX;
    for headroom in 0..16usize {
        let owner = port::ReservationOwner::new(policy(headroom, 0, 0, recorded));
        if owner.immediate().pin().is_ok() {
            derived = headroom;
            break;
        }
    }
    assert_eq!(derived, recorded, "port flips at the recorded floor");
}

#[test]
fn recorded_programs_match() {
    // The immediate envelope the recording ran with (derived, pinned
    // above); the replay builds identical policies from it.
    let mut envelope = None;
    for line in lines("lease.txt") {
        if let Some(rest) = line.strip_prefix("ENVELOPE flip=") {
            envelope = Some(parse_usize(rest));
        }
    }
    let imm = envelope.expect("recorded ENVELOPE line");
    let mut seen = 0;
    for line in lines("lease.txt") {
        if !line.starts_with("LEASE ") {
            continue;
        }
        seen += 1;
        let (ops, steps) = parse_program(&line);
        let blank = policy(64, 1, 1, imm);
        let mut owner = port::ReservationOwner::new(blank);
        let other = port::ReservationOwner::new(blank);
        let mut leases: Vec<Option<port::FdLease>> = Vec::new();
        let mut first_headroom = None;
        let mut reconciled = false;
        for (step_no, (op, (expected_result, expected_snap))) in
            ops.iter().zip(steps.iter()).enumerate()
        {
            let context = format!("case {seen} step {step_no} op {op}");
            let result = if let Some(args) = op.strip_prefix("new:") {
                let (h, w, r) = parse_triple(args);
                if first_headroom.is_none() {
                    first_headroom = Some(h);
                }
                owner = port::ReservationOwner::new(policy(h, w, r, imm));
                leases.clear();
                "ok".to_string()
            } else if let Some(args) = op.strip_prefix("forx:") {
                let parts: Vec<&str> = args.split(',').collect();
                assert_eq!(parts.len(), 4, "forx h,w,r,cap");
                let (h, w, r) = (
                    parse_usize(parts[0]),
                    parse_usize(parts[1]),
                    parse_usize(parts[2]),
                );
                if first_headroom.is_none() {
                    first_headroom = Some(h);
                }
                owner = port::ReservationOwner::for_examined(
                    policy(h, w, r, imm),
                    parse_usize(parts[3]),
                );
                leases.clear();
                "ok".to_string()
            } else if *op == "ex" {
                match owner.examined() {
                    Ok(lease) => {
                        let id = leases.len();
                        leases.push(Some(lease));
                        format!("ok:{id}")
                    }
                    Err(error) => format!("err:{}", lease_err_kind(error)),
                }
            } else if let Some(side) = op.strip_prefix("pin:") {
                let res = if side == "1" {
                    owner.immediate()
                } else {
                    owner.batch()
                };
                match res.pin() {
                    Ok(lease) => {
                        let id = leases.len();
                        leases.push(Some(lease));
                        format!("ok:{id}")
                    }
                    Err(error) => format!("err:{}", lease_err_kind(error)),
                }
            } else if let Some(side) = op.strip_prefix("tr:") {
                let res = if side == "1" {
                    owner.immediate()
                } else {
                    owner.batch()
                };
                match res.transient() {
                    Ok(lease) => {
                        let id = leases.len();
                        leases.push(Some(lease));
                        format!("ok:{id}")
                    }
                    Err(error) => format!("err:{}", lease_err_kind(error)),
                }
            } else if let Some(id) = op.strip_prefix("drop:") {
                let id = parse_usize(id);
                let slot = leases.get_mut(id).expect("recorded live lease id");
                assert!(slot.is_some(), "{context}: recorded live lease");
                drop(slot.take());
                "ok".to_string()
            } else if let Some(args) = op.strip_prefix("rec:") {
                let (h, w, r) = parse_triple(args);
                match owner.reconcile(policy(h, w, r, imm)) {
                    Ok(()) => {
                        reconciled = true;
                        "ok".to_string()
                    }
                    Err(error) => format!("err:{}", lease_err_kind(error)),
                }
            } else if *op == "cap" {
                format!("val:{}", owner.examined_capacity())
            } else if let Some(pair) = op.strip_prefix("same:") {
                let (a, b) = pair.split_once(',').expect("same pair");
                let left = match a {
                    "0" => owner.batch(),
                    "1" => owner.immediate(),
                    "2" => other.batch(),
                    _ => other.immediate(),
                };
                let right = if b == "0" || b == "1" { &owner } else { &other };
                format!("val:{}", left.same_owner(right) as u8)
            } else {
                panic!("unknown op: {op}");
            };
            assert_eq!(&result, expected_result, "{context}: result");
            assert_eq!(owner.snapshot(), *expected_snap, "{context}: snapshot");
            // Transcribed d3a invariant on reconcile-free programs: peaks
            // never exceed the opening headroom.
            if !reconciled {
                let headroom = first_headroom.expect("program opens with new/forx");
                let snap = owner.snapshot();
                assert!(
                    snap.peak_total <= headroom,
                    "{context}: peak_total {} <= {headroom}",
                    snap.peak_total
                );
                assert!(
                    snap.peak_allowance <= headroom,
                    "{context}: peak_allowance {} <= {headroom}",
                    snap.peak_allowance
                );
            }
        }
    }
    assert!(seen >= 1200, "all recorded LEASE programs replay: {seen}");
}

fn lease_err_kind(error: port::LeaseError) -> &'static str {
    match error {
        port::LeaseError::NoHeadroom => "N",
        port::LeaseError::BoundaryNotQuiescent => "B",
    }
}
