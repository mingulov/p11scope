
#[test]
fn d3c_no_attempt_preserves_deadline_streak() {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Packet {
        Threshold,
        Foreign,
        Expired,
        Deadline,
        Valid,
    }
    // Streak after each pass: no-attempt cases neither create a streak from
    // zero nor reset an existing one; only attempted runs move it.
    let plan: [(u32, Packet, u32, usize); 8] = [
        (5401, Packet::Threshold, 0, 0),
        (5402, Packet::Deadline, 1, 1),
        (5403, Packet::Threshold, 1, 0),
        (5404, Packet::Foreign, 1, 0),
        (5405, Packet::Expired, 1, 0),
        (5406, Packet::Deadline, 2, 1),
        (5407, Packet::Deadline, 3, 1),
        (5408, Packet::Valid, 3, 0),
    ];
    let world = d3c_world();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut session = fixture_session();
    let pids: Vec<(u32, Vec<usize>)> = plan.iter().map(|(pid, _, _, _)| (*pid, vec![0])).collect();
    let (world_map, identities) = d3c_world_map(&world, &pids);
    let events = Arc::new(std::sync::Mutex::new(SegmentEvents::default()));
    for (i, (pid, kind, streak, new_runs)) in plan.into_iter().enumerate() {
        let generation = i as u64 + 1;
        let step = match kind {
            Packet::Deadline => {
                FixtureTarget::Deadline(gen_target(generation, &[(pid, segment_range(0), 0)]))
            }
            _ => FixtureTarget::Bytes(gen_target(generation, &[(pid, segment_range(0), 0)])),
        };
        let (mut installed, pass) = d3c_install(
            &world,
            &mut session,
            generation,
            16,
            1,
            &[(0, ANCHOR_OK, 0), (1, ANCHOR_OK, 0)],
            vec![step],
            deadline,
        );
        let runs_before = pass.runs.lock().unwrap().scopes.len();
        let (mut index, _) = d3c_index(&world);
        let prove_set = index.map_files_keys();
        let mut budget = CaptureWorkBudget::default();
        let mut probe = KernelMemberProbe::new(
            &mut installed,
            SegmentIo {
                world: &world_map,
                identities: &identities,
                events: events.clone(),
                runs: pass.runs.clone(),
                owner: pass.owner.clone(),
                exe_reads: Cell::new(0),
                imm_base: pass.owner.snapshot().used[3],
            },
            deadline,
        );
        if kind == Packet::Threshold {
            probe = probe.with_auto_threshold(usize::MAX);
        }
        probe.install_expectations(&mut index).unwrap();
        match kind {
            Packet::Foreign => {
                let foreign = ReservationOwner::new(SegmentPolicy::from_headroom(16, 2, 1));
                let foreign_resources = foreign.batch();
                let refused = d3c_packet_with(
                    probe.segment_proof(),
                    &world_map,
                    &identities,
                    &events,
                    &pass.runs,
                    &pass.owner,
                    &foreign_resources,
                    &prove_set,
                    pid,
                    &mut budget,
                );
                assert_userspace_mapped(&refused);
            }
            Packet::Expired => {
                let mut segio = SegmentIo {
                    world: &world_map,
                    identities: &identities,
                    events: events.clone(),
                    runs: pass.runs.clone(),
                    owner: pass.owner.clone(),
                    exe_reads: Cell::new(0),
                    imm_base: pass.owner.snapshot().used[3],
                };
                let resources = pass.owner.batch();
                let prepared = super::super::sweep_attribution::prepare_confirmation(
                    &mut segio,
                    pid,
                    &prove_set,
                    &mut budget,
                    Some(&resources),
                )
                .unwrap();
                budget.set_deadline(Some(0));
                let stopped = super::super::confirm_shards::prove_and_finish_prepared(
                    &mut segio,
                    pid,
                    prepared,
                    probe.segment_proof(),
                    &resources,
                    &mut budget,
                );
                assert!(
                    matches!(
                        stopped,
                        Confirmation::Lost(
                            super::super::sweep_attribution::AttributionLoss::Budget,
                            _
                        )
                    ),
                    "an already expired deadline attempted proof: {stopped:?}"
                );
                assert_eq!(budget.work_units_count(), 1);
            }
            _ => {
                let out = d3c_packet(
                    probe.segment_proof(),
                    &world_map,
                    &identities,
                    &events,
                    &pass.runs,
                    &pass.owner,
                    &prove_set,
                    pid,
                    &mut budget,
                );
                assert_userspace_mapped(&out);
                assert_eq!(budget.work_units_count(), 1);
            }
        }
        assert_eq!(
            pass.runs.lock().unwrap().scopes.len() - runs_before,
            new_runs,
            "pass {generation} attempted an unexpected run count"
        );
        drop(probe);
        drop(installed);
        assert_eq!(
            session.consecutive_deadlines, streak,
            "pass {generation} moved the deadline streak unexpectedly"
        );
    }
    assert_eq!(session.sticky, Some(KernelSticky::Deadlines));
    assert_eq!(
        session.fallback.totals(),
        KernelFallbackTotals {
            passes: 8,
            pids: 8,
            keys: 8,
            first_reason: Some(KernelFallbackReason::BelowThreshold),
        }
    );
}

#[test]
fn d3c_postparse_deadline_discards_complete_run() {
    // The first segment parses a complete valid run, then the cooperative
    // deadline crosses before any PID finishes: the entire run is discarded
    // and both segments fall back inside their original pins.
    arm_post_parse_expiry();
    let observation = segment_cell(
        &[(9200, vec![0]), (9201, vec![0])],
        6,
        vec![
            FixtureTarget::Bytes(segment_target(&[9200], 0)),
            FixtureTarget::Bytes(segment_target(&[9201], 0)),
        ],
    );
    assert_eq!(observation.attempts, 1);
    assert_eq!(observation.failed_target, Some(RunFailure::Deadline));
    assert_eq!(
        observation.runs.lock().unwrap().scopes.len(),
        1,
        "the demoted pass retried after a post-parse deadline"
    );
    assert_eq!(observation.remaining_steps, 1);
    assert_eq!(
        observation
            .out
            .members
            .iter()
            .map(|member| member.pid)
            .collect::<Vec<_>>(),
        [9200, 9201]
    );
    assert!(observation.out.losses.is_empty());
    assert_eq!(observation.charges, 2);
    assert_eq!(
        observation.events.lock().unwrap().fallback,
        [
            (9200, segment_range(0).0, segment_range(0).1),
            (9201, segment_range(0).0, segment_range(0).1),
        ],
        "a parsed-but-unfinished run kept partial kernel answers"
    );
    assert_eq!(
        observation.fallback,
        KernelFallbackTotals {
            passes: 1,
            pids: 2,
            keys: 1,
            first_reason: Some(KernelFallbackReason::Deadline),
        }
    );
}

#[test]
fn d3c_auto_below_threshold_skips_run_with_actual_fallback() {
    // More total proof PIDs than the injected threshold, but every
    // resource-bounded segment is sub-threshold: auto attempts no
    // production kernel run and discloses actual userspace fallback.
    let observation = segment_cell_with_deadline(
        &[(6101, vec![0]), (6102, vec![0]), (6103, vec![0])],
        6,
        vec![
            FixtureTarget::Bytes(segment_target(&[6101], 0)),
            FixtureTarget::Bytes(segment_target(&[6102], 0)),
            FixtureTarget::Bytes(segment_target(&[6103], 0)),
        ],
        None,
        Some(2),
        Some(0x01021994),
    );
    assert_eq!(observation.attempts, 0);
    assert_eq!(observation.failed_target, None);
    assert!(
        observation.runs.lock().unwrap().scopes.is_empty(),
        "a sub-threshold segment attempted a kernel target run"
    );
    assert_eq!(observation.remaining_steps, 3);
    assert_eq!(
        observation
            .out
            .members
            .iter()
            .map(|member| member.pid)
            .collect::<Vec<_>>(),
        [6101, 6102, 6103]
    );
    assert_eq!(observation.charges, 3);
    assert_eq!(
        observation.events.lock().unwrap().fallback,
        [
            (6101, segment_range(0).0, segment_range(0).1),
            (6102, segment_range(0).0, segment_range(0).1),
            (6103, segment_range(0).0, segment_range(0).1),
        ]
    );
    assert_eq!(
        observation.fallback,
        KernelFallbackTotals {
            passes: 1,
            pids: 3,
            keys: 1,
            first_reason: Some(KernelFallbackReason::BelowThreshold),
        }
    );
}

/// K2 RED (R1a): an overlay key below the cost threshold still takes the
/// kernel run — the threshold arm never diverts it to userspace identity.
#[test]
fn k2_ladder_below_threshold_overlay_attempts_kernel() {
    let observation = segment_cell_with_deadline(
        &[(6101, vec![0]), (6102, vec![0]), (6103, vec![0])],
        6,
        vec![
            FixtureTarget::Bytes(segment_target(&[6101], 0)),
            FixtureTarget::Bytes(segment_target(&[6102], 0)),
            FixtureTarget::Bytes(segment_target(&[6103], 0)),
        ],
        None,
        Some(2),
        Some(scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC),
    );
    assert!(
        observation.attempts > 0,
        "a sub-threshold overlay segment took userspace without a kernel attempt"
    );
    assert_eq!(
        observation
            .out
            .members
            .iter()
            .map(|member| member.pid)
            .collect::<Vec<_>>(),
        [6101, 6102, 6103]
    );
    assert!(
        observation.events.lock().unwrap().fallback.is_empty(),
        "an overlay segment performed userspace range-proof reads"
    );
}

/// K2 RED (R1b): an unproven filesystem below the cost threshold takes
/// the kernel run like an overlay key — fail closed.
#[test]
fn k2_ladder_below_threshold_unproven_attempts_kernel() {
    let observation = segment_cell_with_deadline(
        &[(6101, vec![0]), (6102, vec![0]), (6103, vec![0])],
        6,
        vec![
            FixtureTarget::Bytes(segment_target(&[6101], 0)),
            FixtureTarget::Bytes(segment_target(&[6102], 0)),
            FixtureTarget::Bytes(segment_target(&[6103], 0)),
        ],
        None,
        Some(2),
        None,
    );
    assert!(
        observation.attempts > 0,
        "a sub-threshold unproven segment took userspace without a kernel attempt"
    );
    assert!(
        observation.events.lock().unwrap().fallback.is_empty(),
        "an unproven segment performed userspace range-proof reads"
    );
}

/// K2 RED (R1a): an overlay key whose kernel run fails yields the named
/// loss, never a userspace-identity edge — and the ladder performs no
/// userspace range-proof reads for its ranges.
#[test]
fn k2_ladder_failed_run_overlay_yields_loss_without_reads() {
    let mut bad = segment_target(&[5702], 0);
    bad[0] = 0;
    let observation = segment_cell_with_deadline(
        &[(5702, vec![0])],
        6,
        vec![FixtureTarget::Bytes(bad)],
        None,
        None,
        Some(scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC),
    );
    assert!(
        observation.out.members.is_empty(),
        "a failed overlay run joined by userspace fallback: {:?}",
        observation.out.members
    );
    assert!(
        observation.events.lock().unwrap().fallback.is_empty(),
        "a failed overlay run performed userspace range-proof reads"
    );
    let labels: Vec<&str> = observation
        .out
        .losses
        .keys()
        .map(|loss| loss.label())
        .collect();
    assert_eq!(
        labels,
        ["overlay_kernel_unavailable"],
        "losses: {:?}",
        observation.out.member_losses
    );
}

/// K1-R2 #6: an unvisited overlay request inside a successful kernel run
/// refuses without userspace reads (the `unproven_answer` partial, not
/// a full fallback). Replacing that partial with `None` would read the
/// overlay range here.
#[test]
fn k1_r2_unvisited_overlay_refuses_without_reads() {
    let observation = segment_cell_with_deadline(
        &[(6101, vec![0]), (6102, vec![0])],
        16,
        vec![FixtureTarget::Bytes(segment_target(&[6101], 0))],
        None,
        None,
        Some(scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC),
    );
    assert_eq!(
        observation
            .out
            .members
            .iter()
            .map(|member| member.pid)
            .collect::<Vec<_>>(),
        [6101],
        "unvisited overlay joined or visited overlay lost: {:?}",
        observation.out.member_losses
    );
    assert!(
        observation.events.lock().unwrap().fallback.is_empty(),
        "an unvisited overlay run performed userspace range-proof reads: {:?}",
        observation.events.lock().unwrap().fallback
    );
    let labels: Vec<&str> = observation
        .out
        .losses
        .keys()
        .map(|loss| loss.label())
        .collect();
    assert_eq!(
        labels,
        ["overlay_kernel_unavailable"],
        "losses: {:?}",
        observation.out.member_losses
    );
}

#[test]
fn d3c_forced_kernel_obeys_resource_and_run_caps() {
    // Forced shape (no cost gate) with no iterator headroom: the run is
    // refused before I/O and falls back inside the original pin.
    let world = d3c_world();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut session = fixture_session();
    let (world_map, identities) = d3c_world_map(&world, &[(6201, vec![0])]);
    let events = Arc::new(std::sync::Mutex::new(SegmentEvents::default()));
    let (mut installed, pass) = d3c_install(
        &world,
        &mut session,
        1,
        16,
        1,
        &[(0, ANCHOR_OK, 0), (1, ANCHOR_OK, 0)],
        vec![FixtureTarget::Bytes(gen_target(
            1,
            &[(6201, segment_range(0), 0)],
        ))],
        deadline,
    );
    let (mut index, _) = d3c_index(&world);
    let prove_set = index.map_files_keys();
    let mut budget = CaptureWorkBudget::default();
    let mut probe = KernelMemberProbe::new(
        &mut installed,
        SegmentIo {
            world: &world_map,
            identities: &identities,
            events: events.clone(),
            runs: pass.runs.clone(),
            owner: pass.owner.clone(),
            exe_reads: Cell::new(0),
            imm_base: pass.owner.snapshot().used[3],
        },
        deadline,
    );
    probe.install_expectations(&mut index).unwrap();
    let held = pass.owner.immediate().transient().unwrap();
    let refused = d3c_packet(
        probe.segment_proof(),
        &world_map,
        &identities,
        &events,
        &pass.runs,
        &pass.owner,
        &prove_set,
        6201,
        &mut budget,
    );
    drop(held);
    assert_userspace_mapped(&refused);
    assert_eq!(budget.work_units_count(), 1);
    assert!(
        pass.runs.lock().unwrap().scopes.is_empty(),
        "an over-headroom run reached the target iterator"
    );
    drop(probe);
    assert_eq!(installed.target_attempts, 0);
    assert_eq!(installed.failed_target, None);
    drop(installed);
    assert_eq!(session.consecutive_deadlines, 0);
    assert_eq!(
        events.lock().unwrap().fallback,
        [(6201, segment_range(0).0, segment_range(0).1)]
    );
    assert_eq!(
        session.fallback.totals(),
        KernelFallbackTotals {
            passes: 1,
            pids: 1,
            keys: 1,
            first_reason: Some(KernelFallbackReason::FdHeadroom),
        }
    );
}

#[test]
fn d3c_generation_rollover_refuses_reuse() {
    let world = d3c_world();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut session = fixture_session();
    let ok = [(0, ANCHOR_OK, 0), (1, ANCHOR_OK, 0)];
    let (installed, _) = d3c_install(&world, &mut session, 1, 16, 1, &ok, vec![], deadline);
    drop(installed);
    assert_eq!(session.generation, 1);
    // A reused, rolled-over, or record-ambiguous generation is refused, and
    // the refusal leaves the session usable for the next generation.
    for bad in [1, u64::from(u32::MAX), u64::MAX] {
        let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(16, 0, 0), 1);
        let mut custody = ExaminedCustody::new(owner, BTreeMap::new());
        let scan = custody.begin_scan();
        let held = File::open(world.dir.path().join("examined.so")).unwrap();
        assert!(custody.offer_for_test(scan, world.examined, held));
        custody.reconcile(d3c_policy(16, 1)).unwrap();
        let pass = AnchorPass::prepare(
            &world.pins,
            [(world.provider.key, world.provider_id)],
            custody,
        );
        assert!(
            session.install_anchors(pass, bad, deadline).is_err(),
            "generation {bad} was accepted"
        );
        assert_eq!(session.generation, 1);
        assert!(session.binding.is_none());
    }
    let (installed, _) = d3c_install(&world, &mut session, 2, 16, 1, &ok, vec![], deadline);
    drop(installed);
    assert_eq!(session.generation, 2);
}

// ---- Member-run (TID) cells ----

use super::super::retained_member::RetainedGroupMember;
use super::super::sweep_attribution::AttributionLoss;
use crate::process::PidPin;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// A live `sleep` child: real custody for member mints. The tests mint a
/// leader-as-member on the child, so every member prove runs against a
/// genuinely live (tgid, tid) pair without raw-clone fixtures.
struct SleepChild {
    child: std::process::Child,
}

impl SleepChild {
    fn spawn() -> Self {
        let child = std::process::Command::new("sleep")
            .arg("30")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .die_with_parent()
            .spawn()
            .expect("sleep spawns");
        // A vfork-style spawn returns before the child switches to the new
        // program's mm, so /proc/<pid>/exe can still name this test binary
        // for a moment under load; a confirm read across that switch sees
        // an exec. Wait until the child's exe is no longer ours.
        let ours = std::fs::metadata("/proc/self/exe").expect("own exe");
        let exe = format!("/proc/{}/exe", child.id());
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(theirs) = std::fs::metadata(&exe)
                && (theirs.dev(), theirs.ino()) != (ours.dev(), ours.ino())
            {
                break;
            }
            assert!(Instant::now() < deadline, "sleep never finished its exec");
            std::thread::sleep(Duration::from_millis(1));
        }
        Self { child }
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }
}

impl Drop for SleepChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Fake pin for member cells (no FD; custody lives in the member).
/// The fixture confirm pin: the real open result, so the mint derives
/// its original from the confirm pin like production (never a numeric
/// reopen). `open` stays infallible; the mint propagates a stored error.
struct MemberPin {
    pin: Result<Arc<PidPin>, String>,
}

/// `ConfirmIo` serving canned entries, with an optional REAL member mint.
/// The mint path exercises genuine custody (tgkill, pidfd, birth
/// brackets) on the live child; the kernel side stays scripted.
struct MemberIo {
    entries: Vec<MapEntry>,
    identity: FileIdentity,
    exe: super::super::caller_registry::ExeIdentity,
    mint: bool,
    member_owner: ReservationOwner,
    stashed: Option<RetainedGroupMember>,
    minter: Option<super::super::sweep_attribution::ReservedPin<Arc<PidPin>>>,
    fallback_reads: Rc<RefCell<Vec<(u32, u64, u64)>>>,
}

impl MemberIo {
    fn canned(
        entries: Vec<MapEntry>,
        identity: FileIdentity,
        mint: bool,
        fallback_reads: Rc<RefCell<Vec<(u32, u64, u64)>>>,
    ) -> Self {
        Self {
            entries,
            identity,
            exe: super::super::caller_registry::ExeIdentity {
                dev: 1,
                ino: 2,
                mtime_secs: 0,
                mtime_nanos: 0,
                path: Some("member-fixture".into()),
            },
            mint,
            // Two retained slots, like the production member owner: the
            // member directory plus the dup'd original pidfd.
            member_owner: ReservationOwner::new(SegmentPolicy::from_headroom(64, 1, 2)),
            stashed: None,
            minter: None,
            fallback_reads,
        }
    }
}

impl super::super::sweep_attribution::ConfirmIo for MemberIo {
    type Pin = MemberPin;

    fn open(&mut self, pid: u32) -> Result<Self::Pin, String> {
        Ok(MemberPin {
            pin: PidPin::open(pid).map(Arc::new),
        })
    }

    fn mapped_file(&mut self, pid: u32, start: u64, end: u64) -> Result<FileIdentity, String> {
        self.fallback_reads.borrow_mut().push((pid, start, end));
        // A leader-path read for a zombie pid fails like the real kernel
        // (ESRCH): only the member path serves it. Live pids keep the
        // canned identity, so the existing twins are unchanged.
        if self.stashed.is_none() && crate::process::process_is_zombie(pid) {
            return Err(std::io::Error::from_raw_os_error(libc::ESRCH).to_string());
        }
        Ok(self.identity)
    }

    fn start_time(&self, _: &Self::Pin) -> Option<u64> {
        Some(42)
    }

    fn still_the_same(&self, _: &Self::Pin) -> bool {
        true
    }

    fn exe(&self, _: u32) -> Option<super::super::caller_registry::ExeIdentity> {
        // Member-preferring, like the production routing: a stashed
        // member serves its real exe so prepare and finish agree.
        if let Some(member) = &self.stashed {
            return member.read_exe_identity();
        }
        Some(self.exe.clone())
    }

    fn maps(
        &mut self,
        _: u32,
        _: &mut crate::discovery::scan::CaptureWorkBudget,
    ) -> Result<Vec<MapEntry>, String> {
        Ok(self.entries.clone())
    }

    fn gone(&self, _: u32) -> bool {
        false
    }

    fn mint_member(
        &mut self,
        pid: u32,
        pin: &Self::Pin,
        budget: &mut crate::discovery::scan::CaptureWorkBudget,
    ) -> Result<(), super::super::sweep_attribution::Confirmation> {
        use super::super::sweep_attribution::Confirmation;
        self.stashed = None;
        self.minter = None;
        if !self.mint {
            return Ok(());
        }
        // The original derives from the confirm pin (duplicated), never
        // a numeric reopen; its lease is reserved before the dup, like
        // production.
        let held = pin
            .pin
            .clone()
            .map_err(|error| Confirmation::Lost(AttributionLoss::MapFilesUnavailable, error))?;
        let lease = self
            .member_owner
            .batch()
            .pin()
            .map_err(|error| {
                Confirmation::Lost(
                    AttributionLoss::MapFilesUnavailable,
                    crate::discovery::sweep_attribution::lease_refusal(error),
                )
            })?;
        let original =
            Arc::new(held.try_clone().map_err(|error| {
                Confirmation::Lost(AttributionLoss::MapFilesUnavailable, error)
            })?);
        let deadline = Instant::now() + Duration::from_secs(10);
        match RetainedGroupMember::acquire(&original, pid, &self.member_owner, budget, deadline) {
            Ok(member) => {
                self.stashed = Some(member);
                self.minter = Some(super::super::sweep_attribution::ReservedPin {
                    pin: original,
                    _lease: Some(lease),
                });
                Ok(())
            }
            Err(error) => Err(Confirmation::Lost(
                AttributionLoss::MapFilesUnavailable,
                error,
            )),
        }
    }

    fn take_member(&mut self) -> Option<RetainedGroupMember> {
        self.stashed.take()
    }

    fn return_member(&mut self, _pid: u32, member: Option<RetainedGroupMember>) {
        self.stashed = member;
    }
}

/// One scripted member-run outcome, in run order.
#[derive(Clone, Copy)]
enum MemberOutcome {
    /// The run emits Slot(0) verdicts for every requested range.
    Slot,
    /// The run fails before any byte (demotes later segments).
    Failure(RunFailure),
    /// The prove consumes no scripted step: a pre-read refusal skips
    /// the run entirely. Later `Slot` steps still key by their own
    /// prove position, so the following prove reads its own records.
    NoRead,
}

/// Drives member-cell proves against a fixture session. Singleton
/// requests each run one `prove_and_finish_prepared` (with finish);
/// `multi` runs one direct `prove` over all requests (no finish) so
/// per-request answers stay observable.
struct MemberCellSpec {
    mint: Vec<bool>,
    outcomes: Vec<MemberOutcome>,
    threshold: Option<usize>,
    fail_config: bool,
    /// Post-install config writes the fixture allows before `fail_config`
    /// starts failing: 0 fails the first write, 1 installs a target and
    /// fails its reset.
    fail_config_after: usize,
    multi: bool,
}

struct MemberObservation {
    confirmations: Vec<super::super::sweep_attribution::Confirmation>,
    answers: Vec<Option<MappedIdentities>>,
    pids: Vec<u32>,
    attempts: u32,
    failed_target: Option<RunFailure>,
    fallback: KernelFallbackTotals,
    tids: Vec<Option<(u32, u32)>>,
    pidfds: Vec<Option<i32>>,
    scopes: Vec<BTreeSet<u32>>,
    config_writes: Vec<crate::attach::identity_iter::IdentityConfig>,
    per_pid: BTreeMap<u32, KernelFallbackReason>,
    binding_valid: bool,
    fallback_reads: Vec<(u32, u64, u64)>,
}
