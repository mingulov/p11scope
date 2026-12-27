//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/attach/instance.rs

use super::*;

/// Issuance capability for native birth evidence, never birth grants.
/// Only Session-owned attach code can mint one (private field, constructed
/// solely by the observation sites in this module). Production grant issuance
/// separately requires the opaque validated H0/absence association.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SessionGrantToken(pub(super) ());

/// Finite birth-row read failure: the native rows could not be read.
/// Live map errors and short fixture buffers alike refuse; callers map
/// both to [`BirthObservationRefusal::RowUnreadable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BirthRowError {
    /// The native row lookup failed (map error, detached object).
    Unreadable,
    /// The lookup worked and there is no row. Only an attach observation
    /// accepts this; for every other read it refuses like `Unreadable`.
    Absent,
    /// The row bytes are shorter than the native row (fixture
    /// corruption; native rows are always complete).
    #[cfg_attr(not(test), expect(dead_code, reason = "only the tests build it"))]
    Short,
}

/// Native birth-row reader: the observation pulls the PROC_EPOCH
/// marker row and the admission control row through this, never
/// receiving caller-built structs. Production reads live maps
/// ([`LiveBirthRows`], UNRUN); tests read fixture bytes the real
/// native leaves published.
pub(crate) trait BirthRowReader {
    fn read_marker_row(&mut self) -> std::result::Result<InstanceRecord, BirthRowError>;
    fn read_admission_control(
        &mut self,
    ) -> std::result::Result<p11scope_ebpf_common::JournalAdmissionControl, BirthRowError>;
}

/// Finite birth-observation refusal: which genuine Session producer
/// failed. Observation refuses; nothing is minted.
///
/// The take sub-causes split drift from contention: `EpochDrift`,
/// `CaptureDrift` and `WitnessStale` name a witness that no longer
/// matches live truth, while `TakeDeadline` and `SessionBorrowed`
/// name a take that may succeed on retry. `CurrentPartition` keeps
/// only the unclassified residue (native-read failures); it still
/// retries like any unknown take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BirthObservationRefusal {
    CurrentPartition,
    /// The live re-read epochs moved past the retained receipt
    /// mid-take: truth raced the take, so the next tick re-takes
    /// against current truth. A changed live image is permanent,
    /// not a race, so it refuses as `WitnessStale` instead.
    EpochDrift,
    /// The witness names another capture identity: it outlived its
    /// capture, so no take under this capture can ever validate it.
    CaptureDrift,
    /// The retained receipt is stale and current truth broke with
    /// it (remapped partitions, retired image, moved fence or
    /// changed live image): the birth is dead and only a fresh
    /// birth can attribute again.
    WitnessStale,
    /// The take exceeded its scan slice or the receipt deadline:
    /// unknown, not negative, so the next tick takes again.
    TakeDeadline,
    /// The Session was already borrowed: contention, so the next
    /// tick takes again.
    SessionBorrowed,
    StreamCut,
    AbsenceHistory,
    /// The PROC_EPOCH marker readback is not READY naming the admitted
    /// image's exec id (unpublished, DIRTY, invalid, or another exec).
    MarkerNotReady,
    /// The admission control row trips the failed latch.
    LatchTripped,
    /// The admission control row spent its permit cap.
    SpentExhausted,
    /// The held pidfd no longer pins the birth's process
    /// (exited/reused), or never had a start-time basis to bind.
    CustodyLost,
    /// The sealed attachment names another domain than the admission.
    AttachmentMismatch,
    /// The marker word is not unmarked: something published (READY)
    /// or poisoned (DIRTY) this birth's marker, so absence is unproven.
    MarkerPublished,
    /// The native birth rows could not be read (map error, short
    /// buffer): an unreadable row is never clean evidence.
    RowUnreadable,
    /// The custody binding does not name the admitted
    /// domain/image/caller: the held pidfd is not bound to the
    /// admitted image.
    BindingMismatch,
    /// The observed attach generation is not the sealed closure's
    /// minted generation: the row's `exec_attach_gen` (exec birth)
    /// or the negative scan's attach cell (absence birth) ran under
    /// another closure.
    GenerationMismatch,
    /// The negative witness or the appearance names another process,
    /// domain, or file: not this birth's witness pair.
    AppearanceForeign,
    /// The appearance epochs did not strictly advance past the
    /// negative: no un-journaled exec to backfill.
    AppearanceNotAdvanced,
    /// The real router refused the appearance (already observed at
    /// these epochs, stale era, retired): no accepted mapping.
    #[cfg_attr(not(test), expect(dead_code, reason = "only the tests build it"))]
    AppearanceRejected,
    /// The negative witness is not current and consistent with the
    /// appearance: its retained publication fence is not the
    /// router's current fence, or the appearance's fence is not the
    /// negative's. An absence witness must not bridge a gap that
    /// invalidated its authority; the positive stays withheld.
    NegativeFenceMismatch,
    /// The retained partition receipt no longer matches current
    /// partition truth (its fence is stale, its epochs moved, or its
    /// partitions changed). A seal reuses the same retained witness
    /// on every retry, so this is a definitive negative about that
    /// witness, not a contended attempt: delivery falls back
    /// promptly instead of retrying through the watchdog delay.
    #[cfg_attr(not(test), expect(dead_code, reason = "only the tests build it"))]
    RetainedWitnessMismatch,
    /// The capture stopped (Finish detached the native probes): no
    /// later take can ever succeed, so this is final, never the
    /// contention retry. A seal pending at stop falls back at once
    /// with a named stop-loss gap instead of retrying until the
    /// finish watchdog trips.
    Stopped,
    /// The capture spent its authority (positions exhausted): the
    /// latch never clears, so this is final like [`Self::Stopped`].
    AuthorityExhausted,
    /// The capture's image coverage failed permanently: the latch
    /// never clears, so this is final like [`Self::Stopped`].
    CoverageFailed,
    /// Our hooks were skipped or failed since the calls in question were
    /// proved. Only the next batch's audit takes the new count, and that
    /// batch waits behind this seal: no retry can succeed.
    HooksMoved,
}

impl BirthObservationRefusal {
    /// A refusal naming a capture that ended for good (stop, spent
    /// authority, failed coverage): no retry can recover, so delivery
    /// closes it with a counted capture-end loss.
    pub(crate) fn capture_ended(self) -> bool {
        matches!(
            self,
            Self::Stopped | Self::AuthorityExhausted | Self::CoverageFailed
        )
    }
}

/// Only a genuine H3 admission can construct this retained association.
/// Keep no S1 payload and no caller-selected scalar constructor.
pub(crate) struct BirthAdmissionBinding {
    pub(super) domain: super::super::capture::NativeDomainId,
    pub(super) image: p11scope_ebpf_common::ImageIdentity,
    pub(super) caller: crate::discovery::caller_registry::CallerId,
}

impl BirthAdmissionBinding {
    pub(crate) fn from_admitted(
        admitted: &crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
    ) -> Self {
        let (domain, image, _, caller) = admitted.journal_binding();
        Self {
            domain,
            image,
            caller,
        }
    }
}

/// Shared birth producers: the admitted domain and image, the
/// admission authority's custody binding (the held pidfd bound to the
/// admitted image, live with a start-time basis), and the admission
/// control row's latch and spent bound. Every word is read or derived
/// here; nothing is supplied. The control row is passed in after the
/// caller read it through the birth-row reader.
#[cfg(test)]
pub(super) fn common_birth_words(
    control: &p11scope_ebpf_common::JournalAdmissionControl,
    binding: &crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding,
    attachment: &super::super::AttachedSemanticSet,
    admitted: &crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
) -> std::result::Result<((u64, u64), u64), BirthObservationRefusal> {
    common_retained_birth_words(
        control,
        binding,
        attachment,
        &BirthAdmissionBinding::from_admitted(admitted),
        true,
    )
}

pub(super) fn common_retained_birth_words(
    control: &p11scope_ebpf_common::JournalAdmissionControl,
    binding: &crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding,
    attachment: &super::super::AttachedSemanticSet,
    admitted: &BirthAdmissionBinding,
    live: bool,
) -> std::result::Result<((u64, u64), u64), BirthObservationRefusal> {
    let (domain, image, caller) = (admitted.domain, admitted.image, admitted.caller);
    if attachment.domain() != domain {
        return Err(BirthObservationRefusal::AttachmentMismatch);
    }
    // Bind the held pidfd to the admitted image: the binding must name
    // the admitted domain, image and caller, and its pin is the custody
    // for exactly those. A live pin for another image is not custody.
    if !binding.scope_current()
        || binding.domain() != domain
        || binding.image() != image
        || binding.caller() != caller
    {
        return Err(BirthObservationRefusal::BindingMismatch);
    }
    let custody = binding.pin();
    match custody.life() {
        crate::process::Life::Runs if live => {}
        crate::process::Life::Ended(_) if !live => {}
        _ => return Err(BirthObservationRefusal::CustodyLost),
    }
    let custody_word = custody
        .start_time()
        .ok_or(BirthObservationRefusal::CustodyLost)?;
    if control.failed != 0 {
        return Err(BirthObservationRefusal::LatchTripped);
    }
    if control.spent >= p11scope_ebpf_common::journal_marker::MARKER_ADMIT_CAP {
        return Err(BirthObservationRefusal::SpentExhausted);
    }
    Ok(((image.task_cookie, image.exec_id), custody_word))
}

/// Re-read native truth for a retained admission. This is freshness evidence,
/// not birth authority; only the H0 owner can authorize an initial birth after
/// validating its original candidate and any required committed absence.
pub(crate) fn observe_retained_birth(
    rows: &mut impl BirthRowReader,
    binding: &crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding,
    attachment: &super::super::AttachedSemanticSet,
    admitted: &BirthAdmissionBinding,
    birth: crate::semantics_objects::journal::BirthKind,
) -> std::result::Result<
    crate::semantics_objects::journal::SessionBirthEvidence,
    BirthObservationRefusal,
> {
    use crate::semantics_objects::journal::BirthKind;
    use p11scope_ebpf_common::journal_marker::MarkerRead;
    let record = rows.read_marker_row();
    let control = rows
        .read_admission_control()
        .map_err(|_| BirthObservationRefusal::RowUnreadable)?;
    // Attach-observed births claim no exec publication, so a
    // pre-existing process may have no marker row at all: its
    // absence reads as the unmarked word. Custody and the control
    // row still refuse closed. Every other kind keeps the
    // readable-row-first refusal order.
    let record = if birth == BirthKind::AttachObserved {
        match record {
            Ok(record) => Some(record),
            Err(BirthRowError::Absent) => None,
            Err(_) => return Err(BirthObservationRefusal::RowUnreadable),
        }
    } else {
        Some(record.map_err(|_| BirthObservationRefusal::RowUnreadable)?)
    };
    let (image, custody) =
        common_retained_birth_words(&control, binding, attachment, admitted, true)?;
    let marker_word = if birth == BirthKind::AttachObserved {
        match record {
            Some(record) => {
                // A row stamped by a *later* closure than the
                // sealed one is native truth from the future: it
                // cannot witness this closure's birth. Older (or
                // zero) stamps are the ordinary pre-existing case.
                if record.exec_attach_gen > attachment.generation() {
                    return Err(BirthObservationRefusal::GenerationMismatch);
                }
                match p11scope_ebpf_common::journal_marker::read_word(record.journal_bootstrap) {
                    MarkerRead::Unpublished => 0,
                    MarkerRead::Ready(exec) if exec == image.1 => record.journal_bootstrap,
                    // v0.7.0 issue 1: a DIRTY word passes through into
                    // attach-observed evidence. DIRTY proves a lost
                    // prefix (a watched call was refused or lost), which
                    // attach-observed accounts as not-attributed; it
                    // never authorizes exec or absence. The seal
                    // re-checks the same fresh word through the same
                    // rule, so the birth keeps sealing.
                    MarkerRead::Dirty => record.journal_bootstrap,
                    _ => return Err(BirthObservationRefusal::MarkerNotReady),
                }
            }
            None => 0,
        }
    } else {
        let record = record.expect("non-attach kinds unwrapped the row above");
        match birth {
            BirthKind::ExecMarker => {
                if p11scope_ebpf_common::journal_marker::read_word(record.journal_bootstrap)
                    != MarkerRead::Ready(image.1)
                {
                    return Err(BirthObservationRefusal::MarkerNotReady);
                }
                if record.exec_attach_gen != attachment.generation() {
                    return Err(BirthObservationRefusal::GenerationMismatch);
                }
            }
            BirthKind::AbsenceAppearance if record.journal_bootstrap != 0 => {
                return Err(BirthObservationRefusal::MarkerPublished);
            }
            BirthKind::AbsenceAppearance | BirthKind::AttachObserved => {}
        }
        record.journal_bootstrap
    };
    let token = SessionGrantToken(());
    let evidence = crate::semantics_objects::journal::SessionBirthEvidence::issue(
        &token,
        image,
        marker_word,
        control.failed,
        attachment.generation(),
        custody,
    );
    Ok(evidence)
}

/// Attach-observed birth evidence for a process that ended before its birth
/// was read. Its marker row went with it, which reads as the unmarked word
/// like the missing row of any process older than the attach: this kind
/// claims nothing about the time before its cut. The held pin still names
/// the process, and it must prove that very process ended.
pub(crate) fn observe_ended_birth(
    rows: &mut impl BirthRowReader,
    binding: &crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding,
    attachment: &super::super::AttachedSemanticSet,
    admitted: &BirthAdmissionBinding,
) -> std::result::Result<
    crate::semantics_objects::journal::SessionBirthEvidence,
    BirthObservationRefusal,
> {
    let control = rows
        .read_admission_control()
        .map_err(|_| BirthObservationRefusal::RowUnreadable)?;
    let (image, custody) =
        common_retained_birth_words(&control, binding, attachment, admitted, false)?;
    Ok(
        crate::semantics_objects::journal::SessionBirthEvidence::issue(
            &SessionGrantToken(()),
            image,
            0,
            control.failed,
            attachment.generation(),
            custody,
        ),
    )
}

/// Session-owned exec-marker birth observation. The producers are
/// genuine Session observations end to end: the PROC_EPOCH marker row
/// and admission control row pulled through the birth-row reader (the
/// marker read back READY naming the admitted image's exec id, the
/// row's `exec_attach_gen` equal to the sealed closure's minted
/// generation), the admission authority's custody binding (the held
/// pidfd bound to the admitted image), the sealed successful
/// attachment for the admitted domain, and the admitted image itself.
/// No caller-provided record/control structs on this path. Returns the native
/// evidence issuance token with the observed evidence; neither authorizes a
/// production grant without the validated H0 association. The seal pulls fresh
/// evidence again, so native truth that moved between the two refuses.
///
/// Live map reads stay UNRUN: production wires [`LiveBirthRows`];
/// host tests read fixture bytes the real native leaves published.
#[cfg(test)]
pub(crate) fn observe_exec_birth(
    rows: &mut impl BirthRowReader,
    binding: &crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding,
    attachment: &super::super::AttachedSemanticSet,
    admitted: &crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
) -> std::result::Result<
    (
        SessionGrantToken,
        crate::semantics_objects::journal::SessionBirthEvidence,
    ),
    BirthObservationRefusal,
> {
    use p11scope_ebpf_common::journal_marker::{MarkerRead, read_word};
    let record = rows
        .read_marker_row()
        .map_err(|_| BirthObservationRefusal::RowUnreadable)?;
    let control = rows
        .read_admission_control()
        .map_err(|_| BirthObservationRefusal::RowUnreadable)?;
    let (image, custody_word) = common_birth_words(&control, binding, attachment, admitted)?;
    match read_word(record.journal_bootstrap) {
        MarkerRead::Ready(exec) if exec == image.1 => {}
        _ => return Err(BirthObservationRefusal::MarkerNotReady),
    }
    // READY plus matching image/generation: the row's observed
    // exec_attach_gen must equal the sealed closure's minted
    // generation — an exec stamped under another closure (or never
    // stamped) is not this closure's birth. Checked after the marker
    // readback so a doubly-bad row reports its marker state first.
    if record.exec_attach_gen != attachment.generation() {
        return Err(BirthObservationRefusal::GenerationMismatch);
    }
    let token = SessionGrantToken(());
    let evidence = crate::semantics_objects::journal::SessionBirthEvidence::issue(
        &token,
        image,
        record.journal_bootstrap,
        control.failed,
        record.exec_attach_gen,
        custody_word,
    );
    Ok((token, evidence))
}

/// Session-owned absence-appearance birth observation: the shared
/// producers plus a committed negative witness followed by a
/// router-joined appearance at advanced epochs. The marker row reads
/// back unmarked (absence births never publish, so any publication
/// or poisoning refuses); the sealed provider-free interval names
/// this birth's process and ran after the sealed closure (its attach
/// cell equals the closure's minted generation); and the appearance
/// — same process, domain, and file, strictly advanced epochs past
/// the negative, a full accepted mapping — joins as a
/// router-accepted new observation. The positive stays withheld
/// until the negative commits: every negative check passes before
/// the appearance joins the router. No caller-provided
/// record/control structs on this path. Live map reads stay UNRUN:
/// production wires [`LiveBirthRows`] and live scans.
#[cfg(test)] // Legacy negative-protocol unit seam; production consumes actual H0 novelty.
pub(crate) fn observe_absence_birth(
    rows: &mut impl BirthRowReader,
    absence: crate::attach::image_query::ImageAbsenceProof,
    appearance: crate::attach::image_query::ImageScanProof,
    router: &mut crate::discovery::instances::InstanceRouter,
    binding: &crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding,
    attachment: &super::super::AttachedSemanticSet,
    admitted: &crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
) -> std::result::Result<
    (
        SessionGrantToken,
        crate::semantics_objects::journal::SessionBirthEvidence,
    ),
    BirthObservationRefusal,
> {
    let record = rows
        .read_marker_row()
        .map_err(|_| BirthObservationRefusal::RowUnreadable)?;
    let control = rows
        .read_admission_control()
        .map_err(|_| BirthObservationRefusal::RowUnreadable)?;
    let (image, custody_word) = common_birth_words(&control, binding, attachment, admitted)?;
    if record.journal_bootstrap != 0 {
        return Err(BirthObservationRefusal::MarkerPublished);
    }
    // The negative commits first: the sealed provider-free interval
    // scans the admitted process, and its attach cell is the sealed
    // closure's minted generation — the enumeration ran after this
    // closure's publication. A scan of another process, or one that
    // ran under another closure, is not this birth's witness.
    if absence.image().task_cookie != image.0 {
        return Err(BirthObservationRefusal::AppearanceForeign);
    }
    if absence.attach_generation() != attachment.generation() {
        return Err(BirthObservationRefusal::GenerationMismatch);
    }
    // Same birth's appearance: it continues the negative's process,
    // domain, and file. Anything else is not this birth's
    // appearance.
    if appearance.image().task_cookie != absence.image().task_cookie
        || appearance.domain() != absence.domain()
        || appearance.file_slot() != absence.file_slot()
    {
        return Err(BirthObservationRefusal::AppearanceForeign);
    }
    // Strictly advanced epochs past the negative: the un-journaled
    // exec the birth backfills. Unchanged counters are a
    // re-presentation, not an appearance.
    let before = absence.epochs();
    let after = appearance.epochs();
    if (after.local, after.global) <= (before.local, before.global) {
        return Err(BirthObservationRefusal::AppearanceNotAdvanced);
    }
    // N15: the negative's retained publication fence must be CURRENT
    // (the router's live fence, read here — never a cached value)
    // and CONSISTENT with the appearance before the positive
    // publishes. The router validates only the appearance it
    // receives, so without this an absence witness sealed before a
    // fault-era gap would bridge the gap beside a fresh appearance.
    // Outstanding negatives therefore never survive a gap/void
    // transition: any take after the fence moved refuses here, and
    // the single-shot take consumes the pair, so no later take can
    // recover bootstrap through ordinary S1 recovery (H8:117). The
    // positive stays withheld: this fires before the router join.
    if absence.fence() != router.fence() || appearance.fence() != absence.fence() {
        return Err(BirthObservationRefusal::NegativeFenceMismatch);
    }
    // The negative committed: the appearance must join as a
    // genuinely new observation. Anything else refuses.
    use crate::discovery::instances::ObserveOutcome;
    match router.observe(appearance).0 {
        ObserveOutcome::New => {}
        _ => return Err(BirthObservationRefusal::AppearanceRejected),
    }
    let token = SessionGrantToken(());
    let evidence = crate::semantics_objects::journal::SessionBirthEvidence::issue(
        &token,
        image,
        0,
        control.failed,
        absence.attach_generation(),
        custody_word,
    );
    Ok((token, evidence))
}

/// Production birth-row reader: live PROC_EPOCH and
/// JOURNAL_MARKER_CTL reads through the session's instance maps,
/// bound to the SAME custody the observation checks (constructed from
/// the binding itself — never a separately supplied fd). A
/// never-mutated process has no PROC_EPOCH row, which refuses (there
/// is no admission to read back) rather than reading as zero. UNRUN:
/// live map reads stay out of tests; the Session loop wires this when
/// the journal activates.
/// Custody gate for the production row reads: the SAME pin the
/// observation checks yields the pidfd the maps read through. A
/// pidfd-less (proc-fallback) pin refuses — rows are unreadable
/// without the original pidfd, and no substituted fd is ever read.
pub(super) fn birth_rows_pidfd(
    pin: &crate::process::PidPin,
) -> std::result::Result<BorrowedFd<'_>, BirthRowError> {
    pin.pidfd().map_err(|_| BirthRowError::Unreadable)
}

pub(crate) struct LiveBirthRows<'m> {
    pub(super) maps: &'m InstanceMaps<'m>,
    pub(super) pin: std::sync::Arc<crate::process::PidPin>,
}

impl<'m> LiveBirthRows<'m> {
    pub(crate) fn over(
        maps: &'m InstanceMaps<'m>,
        binding: &crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding,
    ) -> Self {
        Self {
            maps,
            pin: binding.pin(),
        }
    }
}

/// Missing-storage mapping for the production marker-row read (the
/// live reader pulls `record()` through this; UNRUN under live maps).
/// A missing row refuses: a process that never mutated a watched file
/// has no admission to read back (missing/busy/unreadable is not
/// clean zero) — the observation refuses instead of admitting a
/// fabricated default.
pub(super) fn marker_row_or_refuse(
    row: Option<InstanceRecord>,
) -> std::result::Result<InstanceRecord, BirthRowError> {
    row.ok_or(BirthRowError::Absent)
}

/// Detailed-only birth marker control (`JOURNAL_MARKER_CTL[0]`):
/// exact metadata, zero readback, then freeze before any link. A
/// Detailed object must match this compilation's marker selection; a counter
/// bank object with the map is refused without touching it.
/// UNRUN: live map access stays out of tests; the verdict below is
/// pinned over pure values.
pub(in crate::attach) fn prepare_marker_control(
    ebpf: &crate::bpf_maps::Ebpf,
    roots: StaticRoots,
) -> Result<()> {
    const NAME: &str = crate::bpf_maps::instance::journal_marker::LABEL;
    let expected = cfg!(p11scope_birth_marker);
    let map = crate::bpf_maps::instance::journal_marker::map(ebpf);
    if roots == StaticRoots::CounterBanks || !expected {
        return marker_control_verdict(map.is_some(), roots, expected, None);
    }
    let Some(map) = map else {
        return marker_control_verdict(false, roots, expected, None);
    };
    let shape = super::super::policy_shape(NAME, map)?;
    super::super::validate_shape(
        NAME,
        shape,
        super::super::map_metadata(MapType::Array, 4, 16, 1, 0),
    )?;
    let control: Array<&MapData, JournalAdmissionControl> = Array::try_from(map)?;
    let readback = control
        .get(&0, 0)
        .with_context(|| format!("reading {NAME} control row"))?;
    marker_control_verdict(true, roots, expected, Some(readback))?;
    super::super::freeze_map(NAME, map)
}

/// Pure control-row verdict behind [`prepare_marker_control`]: a
/// Detailed session requires the map exactly when this build enabled it. An
/// enabled map needs zero readback before freezing; counter banks forbid it
/// independently of the Detailed build selection.
pub(super) fn marker_control_verdict(
    present: bool,
    roots: StaticRoots,
    expected: bool,
    readback: Option<JournalAdmissionControl>,
) -> Result<()> {
    match (roots, expected, present) {
        (StaticRoots::CounterBanks, _, true) => {
            bail!("JOURNAL_MARKER_CTL present in a counter bank object")
        }
        (StaticRoots::CounterBanks, _, false) | (StaticRoots::Detailed, false, false) => Ok(()),
        (StaticRoots::Detailed, false, true) => {
            bail!("JOURNAL_MARKER_CTL present in a marker-off Detailed object (stale build)")
        }
        (StaticRoots::Detailed, true, false) => {
            bail!("JOURNAL_MARKER_CTL missing from the Detailed object (stale build)")
        }
        (StaticRoots::Detailed, true, true) => match readback {
            Some(control) if control.spent == 0 && control.failed == 0 => Ok(()),
            Some(control) => bail!(
                "JOURNAL_MARKER_CTL moved before links: spent={} failed={}",
                control.spent,
                control.failed
            ),
            None => bail!("JOURNAL_MARKER_CTL has no readback row"),
        },
    }
}

impl BirthRowReader for LiveBirthRows<'_> {
    fn read_marker_row(&mut self) -> std::result::Result<InstanceRecord, BirthRowError> {
        let pidfd = birth_rows_pidfd(&self.pin)?;
        marker_row_or_refuse(
            self.maps
                .record(pidfd)
                .map_err(|_| BirthRowError::Unreadable)?,
        )
    }

    fn read_admission_control(
        &mut self,
    ) -> std::result::Result<p11scope_ebpf_common::JournalAdmissionControl, BirthRowError> {
        self.maps
            .journal_admission_control()
            .map_err(|_| BirthRowError::Unreadable)
    }
}

/// Exec-marker birth source: each take re-runs the exec observation
/// through the injected reader against live native state; the spent
/// issuance token drops with the take (the grant was issued at
/// attestation). Compiled into production builds but constructed only by
/// tests: the live seal checks births through `observe_retained_birth`
/// in `semantic_capture`. Live exec-marker births can succeed in opted-in
/// `--key-operations` sessions, where the journal object publishes both
/// the generation and the READY writer.
#[cfg(test)]
pub(crate) struct ExecBirthSource<'a, R> {
    pub(super) rows: R,
    pub(super) binding:
        &'a crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding,
    pub(super) attachment: &'a super::super::AttachedSemanticSet,
    pub(super) admitted:
        &'a crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
}

#[cfg(test)]
impl<'a, R: BirthRowReader> ExecBirthSource<'a, R> {
    #[cfg(test)]
    pub(crate) fn over(
        rows: R,
        binding: &'a crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding,
        attachment: &'a super::super::AttachedSemanticSet,
        admitted: &'a crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
    ) -> Self {
        Self {
            rows,
            binding,
            attachment,
            admitted,
        }
    }
}

#[cfg(test)]
impl<R: BirthRowReader> crate::semantics_objects::journal::BirthEvidenceSource
    for ExecBirthSource<'_, R>
{
    fn take_birth_evidence(
        &mut self,
        _cut: crate::semantics_objects::journal::SealCut,
    ) -> std::result::Result<
        crate::semantics_objects::journal::SessionBirthEvidence,
        BirthObservationRefusal,
    > {
        observe_exec_birth(&mut self.rows, self.binding, self.attachment, self.admitted)
            .map(|(_token, evidence)| evidence)
    }
}

/// Test-only absence-appearance birth source: each take re-runs the
/// absence observation (committed negative witness, advanced-epoch
/// appearance) against injected native state. The live seal checks
/// absence births through `observe_retained_birth` in `semantic_capture`.
#[cfg(test)]
pub(crate) struct AbsenceBirthSource<'a, R> {
    pub(super) rows: R,
    pub(super) absence: Option<crate::attach::image_query::ImageAbsenceProof>,
    pub(super) appearance: Option<crate::attach::image_query::ImageScanProof>,
    pub(super) router: &'a mut crate::discovery::instances::InstanceRouter,
    pub(super) binding:
        &'a crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding,
    pub(super) attachment: &'a super::super::AttachedSemanticSet,
    pub(super) admitted:
        &'a crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
}

#[cfg(test)]
impl<'a, R: BirthRowReader> AbsenceBirthSource<'a, R> {
    /// Wire one absence birth: live rows, the sealed negative
    /// witness, the appearance, and the real router the appearance
    /// must join. (Too many arguments is the honest shape: every
    /// producer is injected, none supplied.)
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn over(
        rows: R,
        absence: crate::attach::image_query::ImageAbsenceProof,
        appearance: crate::attach::image_query::ImageScanProof,
        router: &'a mut crate::discovery::instances::InstanceRouter,
        binding: &'a crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding,
        attachment: &'a super::super::AttachedSemanticSet,
        admitted: &'a crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
    ) -> Self {
        Self {
            rows,
            absence: Some(absence),
            appearance: Some(appearance),
            router,
            binding,
            attachment,
            admitted,
        }
    }
}

#[cfg(test)]
impl<R: BirthRowReader> crate::semantics_objects::journal::BirthEvidenceSource
    for AbsenceBirthSource<'_, R>
{
    fn take_birth_evidence(
        &mut self,
        _cut: crate::semantics_objects::journal::SealCut,
    ) -> std::result::Result<
        crate::semantics_objects::journal::SessionBirthEvidence,
        BirthObservationRefusal,
    > {
        // The witness pair is single-shot: the first take consumes
        // the source's scans, so a reused appearance cannot birth
        // twice. (A second take would need a fresh acquisition; the
        // seal pulls exactly one birth per grant.) Takes after the
        // first fail closed on the consumed scans.
        let absence = self
            .absence
            .take()
            .ok_or(BirthObservationRefusal::AppearanceRejected)?;
        let appearance = self
            .appearance
            .take()
            .ok_or(BirthObservationRefusal::AppearanceRejected)?;
        observe_absence_birth(
            &mut self.rows,
            absence,
            appearance,
            self.router,
            self.binding,
            self.attachment,
            self.admitted,
        )
        .map(|(_token, evidence)| evidence)
    }
}
