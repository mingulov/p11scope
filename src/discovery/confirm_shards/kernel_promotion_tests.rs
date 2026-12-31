//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/confirm_shards.rs

use super::{AcceptedKind, SegmentProof, ShardableIo, SweepAttribution};
use crate::discovery::caller_registry::ExeIdentity;
use crate::discovery::identity::{ExaminedObject, PinnedObjectId};
use crate::discovery::kernel_identity::{ProofDecision, RunFailure};
use crate::discovery::scan::CaptureWorkBudget;
use crate::discovery::sweep_attribution::{
    AttributionLoss, ConfirmIo, KnownKeyIndex, ObjectChecks, RANGE_NOT_MAPPED, SegmentPolicy,
};
use scopekit_hostenv::lease::ReservationOwner;
use scopekit_identity::file::keys::StatFileId;
use scopekit_identity::file::mapped::MappedFile;
use scopekit_procfs::maps::{Device, MapEntry, ObjectKey};
use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::{AsFd as _, AsRawFd as _};
use std::sync::{Arc, Mutex};

const PROVIDER: u64 = 7_001;
const LIBC: u64 = 7_002;
const OBJECT: PinnedObjectId = PinnedObjectId(1);
const PROMOTED: u32 = 1001;

fn key(inode: u64) -> ObjectKey {
    ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode,
    }
}

fn vm_file(inode: u64) -> StatFileId {
    StatFileId::from_word(37, inode, None)
}

fn entry(start: u64, perms: &[u8; 4], inode: u64, path: &str) -> MapEntry {
    MapEntry {
        start,
        end: start + 0x1000,
        permissions: *perms,
        file_offset: 0,
        device: Device { major: 8, minor: 1 },
        inode,
        raw_path: Some(path.as_bytes().to_vec()),
    }
}

/// Phase 1 sees libc only (Idle); the confirmation re-read sees the
/// provider arrive (a caller), so the stale Idle promotes.
fn phase_one() -> Vec<MapEntry> {
    vec![
        entry(0x2000_0000, b"r--p", LIBC, "/usr/lib/libc.so.6"),
        entry(0x2000_1000, b"r-xp", LIBC, "/usr/lib/libc.so.6"),
    ]
}

fn confirm_maps() -> Vec<MapEntry> {
    vec![
        entry(
            0x1000_0000,
            b"r--p",
            PROVIDER,
            "/usr/lib/softhsm/libsofthsm2.so",
        ),
        entry(
            0x1000_1000,
            b"r-xp",
            PROVIDER,
            "/usr/lib/softhsm/libsofthsm2.so",
        ),
        entry(0x2000_0000, b"r--p", LIBC, "/usr/lib/libc.so.6"),
        entry(0x2000_1000, b"r-xp", LIBC, "/usr/lib/libc.so.6"),
    ]
}

struct Checks;

impl ObjectChecks for Checks {
    fn nonunique_inodes(&self, _: PinnedObjectId) -> Result<Option<&'static str>, String> {
        Ok(None)
    }
    fn unchanged(&self, _: PinnedObjectId) -> Result<bool, String> {
        Ok(true)
    }
    fn mapped_identity(&self, _: PinnedObjectId) -> Result<MappedFile, String> {
        Ok(MappedFile {
            identity: vm_file(PROVIDER),
            fs_magic: Some(0x01021994),
        })
    }
}

fn index() -> KnownKeyIndex {
    KnownKeyIndex::build(
        [(key(PROVIDER), Some(OBJECT))],
        &BTreeMap::from([(key(PROVIDER), OBJECT)]),
        [ExaminedObject {
            key: key(LIBC),
            identity: vm_file(LIBC),
            key_is_identity: false,
        }],
        &Checks,
    )
    .0
}

/// An fd-backed pin: the promotion borrows this fd, never a reopen.
struct Pin {
    file: std::fs::File,
}

/// One pin touch in prepare → prove → finish order, shared by the
/// scripted I/O and the scripted hook so the test pins the whole
/// sequence to a single pin identity.
#[derive(Debug, PartialEq, Eq)]
enum PinEvent {
    Open { pid: u32, fd: i32 },
    Prove { pid: u32, fd: Option<i32> },
    StillSame { fd: i32 },
    StartTime { fd: i32 },
}

/// The scripted `/proc`: libc ranges read stale (remapped since the
/// sweep), provider ranges read their file. Every `open` is logged
/// with its fd so the test pins the borrowed pidfd to the charged pin.
struct FakeIo {
    opens: Arc<Mutex<Vec<(u32, i32)>>>,
    trace: Arc<Mutex<Vec<PinEvent>>>,
}

impl ConfirmIo for FakeIo {
    type Pin = Pin;

    fn borrowed_pidfd<'a>(&self, pin: &'a Self::Pin) -> Option<std::os::fd::BorrowedFd<'a>> {
        Some(pin.file.as_fd())
    }

    fn mapped_file(&mut self, _pid: u32, start: u64, _end: u64) -> Result<StatFileId, String> {
        match start >> 28 {
            1 => Ok(vm_file(PROVIDER)),
            _ => Err(RANGE_NOT_MAPPED.into()),
        }
    }

    fn open(&mut self, pid: u32) -> Result<Pin, String> {
        let file = std::fs::File::open("/dev/null").map_err(|error| error.to_string())?;
        self.opens.lock().unwrap().push((pid, file.as_raw_fd()));
        self.trace.lock().unwrap().push(PinEvent::Open {
            pid,
            fd: file.as_raw_fd(),
        });
        Ok(Pin { file })
    }

    fn start_time(&self, pin: &Pin) -> Option<u64> {
        self.trace.lock().unwrap().push(PinEvent::StartTime {
            fd: pin.file.as_raw_fd(),
        });
        Some(7_007)
    }

    fn still_the_same(&self, pin: &Pin) -> bool {
        self.trace.lock().unwrap().push(PinEvent::StillSame {
            fd: pin.file.as_raw_fd(),
        });
        true
    }

    fn exe(&self, _pid: u32) -> Option<ExeIdentity> {
        Some(ExeIdentity {
            dev: 1,
            ino: 100,
            mtime_secs: 10,
            mtime_nanos: 0,
            path: Some("/usr/bin/caller".into()),
        })
    }

    fn maps(&mut self, pid: u32, _budget: &mut CaptureWorkBudget) -> Result<Vec<MapEntry>, String> {
        assert_eq!(pid, PROMOTED, "only the promoted pid re-reads its maps");
        Ok(confirm_maps())
    }

    fn gone(&self, _pid: u32) -> bool {
        false
    }
}

impl super::ShardableIo for FakeIo {
    type Maps = std::io::Cursor<Vec<u8>>;

    fn open_maps(&mut self, _pid: u32) -> std::io::Result<Self::Maps> {
        panic!("the Idle segment never opens maps");
    }

    fn maps_now(&self) -> Option<u64> {
        Some(1_000_000)
    }
}

struct HookCall {
    pids: Vec<u32>,
    confirms: Vec<bool>,
    pidfds: Vec<Option<i32>>,
    userspace: bool,
    reason: Option<RunFailure>,
}

/// The scripted kernel hook: records every batch (pids, Confirm vs
/// Idle, borrowed pidfds) and answers userspace, so the test sees
/// the substitution the driver must disclose. The recorded
/// `userspace` flag and `reason` are derived from the answer
/// actually returned, never hardcoded.
struct ScriptedHook {
    calls: Arc<Mutex<Vec<HookCall>>>,
    reason: RunFailure,
    trace: Arc<Mutex<Vec<PinEvent>>>,
}

impl SegmentProof for ScriptedHook {
    fn prove<'r>(
        &'r mut self,
        batch: &super::AcceptedBatch<'_>,
        _budget: &mut CaptureWorkBudget,
        _resources: &scopekit_hostenv::lease::IoResources,
    ) -> ProofDecision<'r> {
        let decision = ProofDecision::Userspace(self.reason);
        let mut call = HookCall {
            pids: Vec::new(),
            confirms: Vec::new(),
            pidfds: Vec::new(),
            userspace: matches!(
                decision,
                ProofDecision::Userspace(_) | ProofDecision::UserspaceExceptOverlay { .. }
            ),
            reason: match decision {
                ProofDecision::Userspace(reason)
                | ProofDecision::UserspaceExceptOverlay { reason, .. } => Some(reason),
                ProofDecision::Kernel(_) => None,
            },
        };
        for request in batch.requests() {
            call.pids.push(request.pid());
            call.confirms
                .push(matches!(request.kind(), AcceptedKind::Confirm));
            call.pidfds.push(request.pidfd().map(|fd| fd.as_raw_fd()));
            self.trace.lock().unwrap().push(PinEvent::Prove {
                pid: request.pid(),
                fd: request.pidfd().map(|fd| fd.as_raw_fd()),
            });
        }
        self.calls.lock().unwrap().push(call);
        decision
    }
}

/// The production driver consults the hook for the phase-D
/// promotion: one charged single-Confirm batch on the retained
/// pin's borrowed pidfd, and the userspace substitution disclosed
/// by the hook's answer while the member still attributes.
#[test]
fn phase_d_promotion_with_hook_charges_prepare_prove_finish_on_the_pin() {
    let opens = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::new(Mutex::new(Vec::new()));
    let trace = Arc::new(Mutex::new(Vec::new()));
    let make_io = || FakeIo {
        opens: opens.clone(),
        trace: trace.clone(),
    };
    let sweep = vec![(PROMOTED, phase_one())];
    let policy = SegmentPolicy::from_headroom(16, 1, sweep.len());
    let owner = ReservationOwner::new(policy);
    let mut budget = CaptureWorkBudget::default();
    let mut hook = ScriptedHook {
        calls: calls.clone(),
        reason: RunFailure::TargetLimit,
        trace: trace.clone(),
    };
    let out = attribute_unselected_with_segment_proof(
        &sweep,
        &BTreeSet::new(),
        &BTreeSet::new(),
        &index(),
        &mut budget,
        policy,
        &owner,
        1,
        &make_io,
        &mut hook,
    );
    let calls = calls.lock().unwrap();
    assert_eq!(
        calls.len(),
        2,
        "the promotion must consult the hook instead of bypassing it"
    );
    // The segment batch carries the Idle request without a pidfd.
    assert_eq!(calls[0].pids, [PROMOTED]);
    assert_eq!(calls[0].confirms, [false]);
    assert_eq!(calls[0].pidfds, [None]);
    // The promotion is a single charged Confirm borrowing the one
    // retained pin: exactly one open, and the batch borrows its fd.
    let opens = opens.lock().unwrap();
    assert_eq!(
        opens.len(),
        1,
        "the promotion opens one pin, never a reopen"
    );
    assert_eq!(opens[0].0, PROMOTED);
    assert_eq!(calls[1].pids, [PROMOTED]);
    assert_eq!(calls[1].confirms, [true]);
    assert_eq!(
        calls[1].pidfds,
        [Some(opens[0].1)],
        "the promotion proves on the borrowed pin, not a numeric reopen"
    );
    // The hook answered userspace for the promotion (the disclosed
    // substitution), and the member still attributes inside its
    // original pin through the userspace fallback.
    assert!(calls[1].userspace);
    assert_eq!(
        out.members
            .iter()
            .map(|member| member.pid)
            .collect::<Vec<_>>(),
        [PROMOTED],
        "the promoted member attributes through the disclosed fallback"
    );
}

/// The immediate path (`retained == 0`) consults the hook for its
/// phase-D promotion too: prepare → prove → finish in order on one
/// pin, and the hook's userspace fallback (with its reason) in the
/// confirmation record — never a hook-bypassing reopen.
#[test]
fn immediate_promotion_with_hook_charges_prepare_prove_finish_on_the_pin() {
    let opens = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::new(Mutex::new(Vec::new()));
    let trace = Arc::new(Mutex::new(Vec::new()));
    let make_io = || FakeIo {
        opens: opens.clone(),
        trace: trace.clone(),
    };
    let sweep = vec![(PROMOTED, phase_one())];
    // Headroom 5 keeps the immediate envelope (headroom >= 3) while
    // forcing `retained == 0` (no workers), so this PID runs through
    // `immediate_one`.
    let policy = SegmentPolicy::from_headroom(5, 1, sweep.len());
    assert_eq!(policy.retained, 0);
    let owner = ReservationOwner::new(policy);
    let mut budget = CaptureWorkBudget::default();
    let mut hook = ScriptedHook {
        calls: calls.clone(),
        reason: RunFailure::TargetLimit,
        trace: trace.clone(),
    };
    let out = attribute_unselected_with_segment_proof(
        &sweep,
        &BTreeSet::new(),
        &BTreeSet::new(),
        &index(),
        &mut budget,
        policy,
        &owner,
        1,
        &make_io,
        &mut hook,
    );
    let calls = calls.lock().unwrap();
    assert_eq!(
        calls.len(),
        1,
        "the immediate promotion must consult the hook instead of bypassing it"
    );
    let opens = opens.lock().unwrap();
    assert_eq!(
        opens.len(),
        1,
        "the promotion opens one pin, never a reopen"
    );
    assert_eq!(opens[0].0, PROMOTED);
    assert_eq!(calls[0].pids, [PROMOTED]);
    assert_eq!(calls[0].confirms, [true]);
    assert_eq!(
        calls[0].pidfds,
        [Some(opens[0].1)],
        "the promotion proves on the borrowed pin, not a numeric reopen"
    );
    // The hook's answer for the promotion call, as returned: a
    // userspace fallback carrying its reason (both derived from
    // the actual `ProofDecision`, never hardcoded).
    assert!(calls[0].userspace);
    assert_eq!(calls[0].reason, Some(RunFailure::TargetLimit));
    // The full charged sequence ran in order on that one pin:
    // prepare opened it, prove borrowed it, finish held it.
    assert_eq!(
        *trace.lock().unwrap(),
        [
            PinEvent::Open {
                pid: PROMOTED,
                fd: opens[0].1
            },
            PinEvent::Prove {
                pid: PROMOTED,
                fd: Some(opens[0].1)
            },
            PinEvent::StillSame { fd: opens[0].1 },
            PinEvent::StartTime { fd: opens[0].1 },
        ],
        "prepare, prove and finish must share one pin in order"
    );
    assert_eq!(
        out.members
            .iter()
            .map(|member| member.pid)
            .collect::<Vec<_>>(),
        [PROMOTED],
        "the promoted member attributes through the disclosed fallback"
    );
    // The fallback the hook declared is what the confirmation
    // record holds: the provider match is proven by userspace
    // `map_files` evidence (kernel evidence would be rejected —
    // the index holds no anchor slots), with finish's start time
    // and no losses.
    assert_eq!(out.members.len(), 1);
    let member = &out.members[0];
    assert_eq!(member.start_time, 7_007);
    assert_eq!(member.objects.len(), 1);
    assert_eq!(member.objects[0].key, key(PROVIDER));
    assert_eq!(member.objects[0].object, OBJECT);
    // The only loss is the scripted libc staleness (the fixture
    // reads libc ranges stale by design): nothing rejects the
    // provider fallback evidence itself.
    assert_eq!(
        out.losses,
        BTreeMap::from([(AttributionLoss::MappingChanged, 1)])
    );
    let (loss, detail) = &out.member_losses[&PROMOTED];
    assert_eq!(*loss, AttributionLoss::MappingChanged);
    assert!(
        detail.contains(&format!("inode {LIBC}")),
        "the loss must name the stale libc key, not the provider: {detail}"
    );
}

/// The sweep over a kernel proof with no private witness, so a refused
/// overlay key keeps its named loss. The product always runs a witness.
#[allow(clippy::too_many_arguments)]
pub(crate) fn attribute_unselected_with_segment_proof<Io, F>(
    sweep: &[(u32, Vec<MapEntry>)],
    unavailable: &BTreeSet<u32>,
    selected: &BTreeSet<u32>,
    index: &KnownKeyIndex,
    budget: &mut CaptureWorkBudget,
    policy: SegmentPolicy,
    owner: &ReservationOwner,
    threads: usize,
    make_io: &F,
    hook: &mut impl SegmentProof,
) -> SweepAttribution
where
    Io: ShardableIo,
    Io::Pin: Send,
    F: Fn() -> Io + Sync,
{
    super::attribute_optional::attribute_unselected_with_optional_proof(
        sweep,
        unavailable,
        selected,
        index,
        budget,
        policy,
        owner,
        threads,
        make_io,
        Some(hook),
        None,
        0,
        0,
    )
    .0
}
