
#[test]
fn object_journal_settle_bootstrap_rejection_fails_the_seal() {
    // I1: a seal whose required bootstrap authority the model
    // rejects fails (ModelRefused) instead of succeeding with the
    // rejection riding along: no frontier advance, no pruning,
    // staged inputs kept for a later seal.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest_calls(2);
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 40));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("first seal passes");
    assert!(scene.adapter.staged.open.is_empty());
    // A model-side refusal the adapter mirror never drove: an
    // unbound refused begin fences the model's authority.
    let domain = super::ObjectDomain::sealed(&proof);
    let _ = scene.model.note_refused_begin(
        domain,
        super::RefCut::reference(99),
        scene.adapter.ledger_mut(),
    );
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    let failure = scene
        .seal(&bootstrap)
        .expect_err("rejected authority fails the seal");
    assert_eq!(failure.gap, JournalGap::ModelRefused);
    // Nothing advanced, nothing pruned, nothing tainted: the key
    // can seal again once authority clears.
    let state = scene.adapter.domains.keys.get(&proof.key).expect("sealed key");
    assert_eq!(state.sealed_through, 2);
    assert!(!state.refused && !state.tainted);
    assert!(!scene.adapter.staged.open.is_empty());
}

#[test]
fn object_journal_settle_prefix_contradiction_fails_the_seal() {
    // I1: a seal whose open alignment the model contradicts fails
    // (ModelRefused) — including a continuation seal, which claims
    // no new bootstrap but still requires the model's agreement on
    // the listed opens.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function_n("C_Sign", 2);
    let sign = function_id("C_Sign");
    scene.ingest(&begin_bytes(1, 1, sign, 0));
    let bootstrap = scene.bootstrap(proof, 0);
    let held = scene.seal(&bootstrap).expect("open call seals held");
    let ticket = held.prefix.settled()[0].ticket;
    // The model's custody diverges behind the adapter's back: the
    // ticket the adapter still lists as open is gone.
    let _ = scene.model.outcome_lost(
        crate::semantics_objects::LostOutcome::Ticket(ticket, super::RefCut::reference(999)),
        scene.adapter.ledger_mut(),
    );
    scene.ingest(&begin_bytes(1, 2, sign, 0));
    let failure = scene
        .seal(&bootstrap)
        .expect_err("contradicted alignment fails the seal");
    assert_eq!(failure.gap, JournalGap::ModelRefused);
    let state = scene.adapter.domains.keys.get(&proof.key).expect("sealed key");
    assert_eq!(state.sealed_through, 1);
    assert!(!state.refused && !state.tainted);
}

#[test]
fn object_journal_fence_is_strictly_above_birth() {
    // I1: the derived fence strictly increments the birth. Absence
    // births at cut 5 with history above; the seal claims 6, never 5.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let template = begin_bytes(1, 1, create, 0);
    for _ in 1..=5u64 {
        let mut seen = ordinary_for(&template, 0);
        seen.slot = 99;
        scene.ingest_algorithm_quiet(seen);
    }
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let evidence = SessionBirthEvidence::scripted(
        (COOKIE, EXEC),
        p11scope_ebpf_common::journal_marker::MARKER_UNPUBLISHED,
        0,
        scene.closure_generation(),
        1,
    );
    let grant = SessionBirthGrant::scripted_with_evidence(
        proof,
        BirthKind::AbsenceAppearance,
        5,
        scene.closure_generation(),
        evidence,
    );
    let birth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("absence attests at 5");
    let success = scene.seal(&birth).expect("birth seals");
    assert_eq!(success.prefix.birth_cut(), 5);
    assert_eq!(success.prefix.bootstrap_cut(), Some(6));
}

#[test]
fn object_journal_model_floors_refuse_cut_exhaustion() {
    // Carryover 7: the derived floor is strictly above every
    // authority bound, and cut-space exhaustion refuses explicitly
    // instead of saturating (an unchanged MAX frontier must never
    // pass again). The seal's floor inputs never exceed the
    // consumed frontier, so exhaustion is unreachable end to end;
    // this pins the real derivation helper the seal calls.
    assert_eq!(derive_model_floors(5, 3, 0, None, &[]), Ok(6));
    assert_eq!(derive_model_floors(5, 9, 7, Some(4), &[6]), Ok(10));
    assert_eq!(
        derive_model_floors(5, 9, 7, Some(u64::MAX), &[]),
        Err(JournalGap::CutExhausted)
    );
    assert_eq!(
        derive_model_floors(u64::MAX, 0, 0, None, &[]),
        Err(JournalGap::CutExhausted)
    );
    assert_eq!(
        derive_model_floors(0, 0, 0, None, &[u64::MAX]),
        Err(JournalGap::CutExhausted)
    );
}

#[test]
fn object_journal_held_below_floors_continues_without_claim() {
    // I1: held calls pinning below the floors make the seal a
    // continuation: no new bootstrap is claimed (None), the model
    // keeps its floor, and no doomed fence draws a refusal.
    let mut scene = Scene::new_with_limits(
        image_default(),
        JournalLimits {
            open_calls: 2,
            thread_floors: 8,
            refused_begins: 2,
            domain_keys: 4,
            image_sightings: 8,
        },
    );
    let proof = scene.attest();
    scene.attest_session_function(0x1111_1111_1111_1111, "C_CreateObject");
    scene.attest_session_function(0x2222_2222_2222_2222, "C_CreateObject");
    let create = function_id("C_CreateObject");
    let mut first = begin_bytes(1, 1, create, 0);
    put_u64(&mut first, 80, 0x1111_1111_1111_1111);
    let mut second = begin_bytes(1, 2, create, 0);
    put_u64(&mut second, 80, 0x2222_2222_2222_2222);
    scene.ingest(&first);
    scene.ingest(&second);
    let third = begin_bytes(1, 3, create, 0);
    assert_eq!(
        scene.ingest(&third),
        JournalDisposition::BeginRefusedCapacity
    );
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&third, 0)),
        JournalDisposition::ReturnObserved
    );
    let mut pad = ordinary_for(&third, 0);
    pad.slot = 99;
    scene.ingest_ordinary(pad);
    let bootstrap = scene.bootstrap(proof, 0);
    let success = scene.seal(&bootstrap).expect("continuation seals");
    assert_eq!(success.prefix.bootstrap_cut(), None);
    assert!(
        !success.effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Gap {
                reason: super::ObjectGap::BootstrapRefused
            }
        )),
        "no doomed fence, no refusal: {:?}",
        success.effects.effects
    );
    assert!(scene.adapter.staged.refused.is_empty());
}

#[test]
fn object_journal_late_terminal_emits_delta() {
    // I2: a terminal arriving after its BEGIN's first seal appears in
    // the closing prefix as an explicit terminal delta — H9's
    // delivery contract, not just the model result.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function("C_Sign");
    // The held call is neutral (a slow operation), mirroring the
    // long-open test: a held creation would genuinely collide.
    let sign = function_id("C_Sign");
    let begin = begin_bytes(1, 1, sign, 0);
    scene.ingest(&begin);
    let bootstrap = scene.bootstrap(proof, 0);
    let held = scene.seal(&bootstrap).expect("open call seals held");
    assert_eq!(held.prefix.settled().len(), 1);
    let ticket = held.prefix.settled()[0].ticket;
    assert_eq!(held.prefix.settled()[0].end_cut, None);
    assert_eq!(
        scene.ingest(&end_bytes_absent(&begin, 0, ENTRY_NS + 90)),
        JournalDisposition::EndStaged
    );
    let closed = scene.seal(&bootstrap).expect("closing seal passes");
    assert!(closed.prefix.open_keys().is_empty());
    let delta = closed
        .prefix
        .settled()
        .iter()
        .find(|summary| summary.ticket == ticket)
        .expect("closing prefix carries the terminal delta");
    assert_eq!(delta.begin_cut, 1);
    assert_eq!(delta.end_cut, Some(scene.adapter.stream.consumed_through));
    assert!(!delta.abandoned);
}

#[test]
fn object_journal_production_birth_requires_session_evidence() {
    // C1: the production constructor takes a Session-owned birth
    // grant; there is no grantless stream-inference path (it does not
    // compile). A grant consistent with retained truth attests and
    // seals; inconsistent or stale grants refuse at the backstop.
    // Production grants mint only through the Session issuance
    // capability, which has no issuance site until the H8-D native
    // witnesses wire — so production attestation fails closed.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    scene.ingest(&begin_bytes(1, 1, create, 0));
    scene.install_observed_closure();
    let grant =
        SessionBirthGrant::scripted(proof, BirthKind::ExecMarker, 0, scene.closure_generation());
    let birth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("consistent grant attests");
    scene.seal(&birth).expect("granted birth seals");
    // The image was sighted at 1, so an exec claim at cut 1 refuses
    // even with a grant in hand: the grant is checked, not trusted.
    let inconsistent =
        SessionBirthGrant::scripted(proof, BirthKind::ExecMarker, 1, scene.closure_generation());
    assert_eq!(
        BootstrapReceipt::attest(&scene.adapter, &inconsistent),
        Err(BirthRefusal::NoveltyBroken)
    );
    // A grant under a non-live generation refuses at the constructor.
    let aux = AttestationFixture::new(image_default());
    let stale = SessionBirthGrant::scripted(
        proof,
        BirthKind::ExecMarker,
        0,
        aux.attachment().generation(),
    );
    assert_eq!(
        BootstrapReceipt::attest(&scene.adapter, &stale),
        Err(BirthRefusal::ClosureStale)
    );
}

#[test]
fn object_journal_closure_reattest_requires_fresh_session_evidence() {
    // C1: installing a new closure retires the old grant.
    // Re-attesting with the old grant refuses; only a fresh grant
    // under the live generation (fresh Session attachment evidence)
    // attests.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    scene.ingest(&begin_bytes(1, 1, create, 0));
    scene.install_observed_closure();
    let old_grant =
        SessionBirthGrant::scripted(proof, BirthKind::ExecMarker, 0, scene.closure_generation());
    BootstrapReceipt::attest(&scene.adapter, &old_grant).expect("observed grant attests");
    let aux = AttestationFixture::new(image_default());
    assert!(
        scene
            .adapter
            .install_closure_grant(&SessionClosureGrant::observe(aux.attachment()))
    );
    assert_eq!(
        BootstrapReceipt::attest(&scene.adapter, &old_grant),
        Err(BirthRefusal::ClosureStale)
    );
    let fresh = SessionBirthGrant::scripted(
        proof,
        BirthKind::ExecMarker,
        0,
        aux.attachment().generation(),
    );
    BootstrapReceipt::attest(&scene.adapter, &fresh).expect("fresh grant attests");
}

#[test]
fn object_journal_birth_grant_evidence_is_checked() {
    // C1: the grant's Session-observed native evidence is CHECKED at
    // attestation, not just carried. Each corruption below refuses
    // with EvidenceMismatch; canonical evidence attests. Marker
    // words use the real native encoding (low two bits state).
    use p11scope_ebpf_common::journal_marker::{MARKER_DIRTY, MARKER_UNPUBLISHED, ready_word};
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    // Ordinal 1 observes the image without affecting it (proved
    // irrelevant), so absence can birth at cut 1; the BEGIN at 2
    // keeps exec novel only at cut 0.
    let mut seen = ordinary_for(&begin, 0);
    seen.slot = 99;
    scene.ingest_algorithm_quiet(seen);
    scene.ingest(&begin);
    let image = (COOKIE, EXEC);
    let ready = ready_word(EXEC);
    let closure = scene.closure_generation();
    let bad_exec = [
        // Wrong observed image.
        SessionBirthEvidence::scripted((COOKIE + 1, EXEC), ready, 0, closure, 1),
        // Zero custody binds nothing.
        SessionBirthEvidence::scripted(image, ready, 0, closure, 0),
        // A tripped admission latch withholds birth.
        SessionBirthEvidence::scripted(image, ready, 1, closure, 1),
        // Unpublished is not an exec publication.
        SessionBirthEvidence::scripted(image, MARKER_UNPUBLISHED, 0, closure, 1),
        // A scope-dirtied marker is not an exec publication.
        SessionBirthEvidence::scripted(image, MARKER_DIRTY, 0, closure, 1),
        // An invalid marker word refuses.
        SessionBirthEvidence::scripted(image, ready | 1, 0, closure, 1),
        // The marker names another exec id.
        SessionBirthEvidence::scripted(image, ready_word(EXEC + 1), 0, closure, 1),
        // The exec did not happen under this closure.
        SessionBirthEvidence::scripted(image, ready, 0, closure.wrapping_add(1), 1),
    ];
    for evidence in bad_exec {
        let grant = SessionBirthGrant::scripted_with_evidence(
            proof,
            BirthKind::ExecMarker,
            0,
            scene.closure_generation(),
            evidence,
        );
        assert_eq!(
            BootstrapReceipt::attest(&scene.adapter, &grant),
            Err(BirthRefusal::EvidenceMismatch)
        );
    }
    // Absence requires the unmarked word: READY, dirty and
    // invalid words all refuse as absence evidence.
    for word in [ready, MARKER_DIRTY, ready | 1] {
        let evidence = SessionBirthEvidence::scripted(image, word, 0, closure, 1);
        let grant = SessionBirthGrant::scripted_with_evidence(
            proof,
            BirthKind::AbsenceAppearance,
            1,
            scene.closure_generation(),
            evidence,
        );
        assert_eq!(
            BootstrapReceipt::attest(&scene.adapter, &grant),
            Err(BirthRefusal::EvidenceMismatch)
        );
    }
    // Canonical evidence attests both kinds.
    for birth in [BirthKind::ExecMarker, BirthKind::AbsenceAppearance] {
        let cut = u64::from(birth == BirthKind::AbsenceAppearance);
        let grant = SessionBirthGrant::scripted(proof, birth, cut, scene.closure_generation());
        BootstrapReceipt::attest(&scene.adapter, &grant).expect("canonical evidence attests");
    }
}

/// C1 genuine-producer rig: the birth-row publisher fixture runs
/// the REAL marker leaves over real rows and dumps native bytes.
/// Only the argv parameters are injected; every dumped byte comes
/// from the production publication/dirty/admission
/// implementation. See
/// `tests/fixtures/object-journal/birth_row_publisher.c`.
/// Exposed `pub(crate)` so H9 Joint tests can bootstrap from the
/// same genuine-producer chain as T3 founding (see
/// `object_journal_session_exec_birth_observes_genuine_producers`).
pub(crate) struct NativePublisher {
    _dir: tempfile::TempDir,
    binary: std::path::PathBuf,
}

impl NativePublisher {
    pub(crate) fn build() -> Self {
        let dir = tempfile::tempdir().expect("publisher directory");
        let binary = dir.path().join("birth-row-publisher");
        let output = std::process::Command::new("clang-18")
            .args([
                "-O2",
                "-g",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-I",
                "crates/ebpf/native",
                "tests/fixtures/object-journal/birth_row_publisher.c",
                "-o",
            ])
            .arg(&binary)
            .output()
            .expect("execute clang-18");
        assert!(
            output.status.success(),
            "publisher compile: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Self { _dir: dir, binary }
    }

    /// Run the publisher and parse the ROW/CTL hex dumps into the
    /// native structs (little-endian u64 cells, matching the C
    /// layouts byte for byte). Returns the row, the control row,
    /// and the native win count.
    pub(crate) fn publish(
        &self,
        args: &[&str],
    ) -> (
        p11scope_ebpf_common::InstanceRecord,
        p11scope_ebpf_common::JournalAdmissionControl,
        u64,
    ) {
        let output = std::process::Command::new(&self.binary)
            .args(args)
            .output()
            .expect("execute publisher");
        assert!(
            output.status.success(),
            "publisher [{}]: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).expect("publisher utf8");
        let mut row = None;
        let mut control = None;
        let mut wins = None;
        for line in stdout.lines() {
            if let Some(hex) = line.strip_prefix("ROW ") {
                row = Some(parse_published_row(hex));
            } else if let Some(hex) = line.strip_prefix("CTL ") {
                control = Some(parse_published_control(hex));
            } else if let Some(count) = line.strip_prefix("WINS ") {
                wins = Some(count.parse::<u64>().expect("wins integer"));
            }
        }
        (
            row.expect("ROW dump"),
            control.expect("CTL dump"),
            wins.expect("WINS dump"),
        )
    }

    /// Run the publisher with the `exec_attach_gen` word stamped:
    /// the argv-settled exec stamp the generation comparison pins.
    /// Short argv pads with zeros through `nopub` so the stamp
    /// always lands in the sixth slot.
    pub(crate) fn publish_stamped(
        &self,
        args: &[&str],
        stamp: u64,
    ) -> (
        p11scope_ebpf_common::InstanceRecord,
        p11scope_ebpf_common::JournalAdmissionControl,
        u64,
    ) {
        let stamp_arg = stamp.to_string();
        let mut full: Vec<&str> = args.to_vec();
        while full.len() < 5 {
            full.push("0");
        }
        full.push(&stamp_arg);
        self.publish(&full)
    }
}

/// Parse one publisher hex dump (bytes in memory order) into
/// little-endian u64 cells.
fn parse_hex_cells(hex: &str, cells: usize, what: &str) -> Vec<u64> {
    assert_eq!(hex.len(), cells * 16, "{what} hex length");
    let bytes: Vec<u8> = (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).expect("hex byte"))
        .collect();
    bytes
        .as_chunks::<8>()
        .0
        .iter()
        .map(|chunk| u64::from_le_bytes(*chunk))
        .collect()
}

/// 8 slot_plus1 + 8 epoch + flags + exec_attach_gen + marker.
fn parse_published_row(hex: &str) -> p11scope_ebpf_common::InstanceRecord {
    let cells = parse_hex_cells(hex, 19, "ROW");
    p11scope_ebpf_common::InstanceRecord {
        slot_plus1: cells[0..8].try_into().expect("slots"),
        epoch: cells[8..16].try_into().expect("epochs"),
        flags: cells[16],
        exec_attach_gen: cells[17],
        journal_bootstrap: cells[18],
    }
}

fn parse_published_control(hex: &str) -> p11scope_ebpf_common::JournalAdmissionControl {
    let cells = parse_hex_cells(hex, 2, "CTL");
    p11scope_ebpf_common::JournalAdmissionControl {
        spent: cells[0],
        failed: cells[1],
    }
}

/// Birth-row reader over one publisher dump: the rows a real
/// native publication left behind.
pub(crate) struct NativeBirthRows {
    pub(crate) row: p11scope_ebpf_common::InstanceRecord,
    pub(crate) control: p11scope_ebpf_common::JournalAdmissionControl,
}

impl crate::attach::BirthRowReader for NativeBirthRows {
    fn read_marker_row(
        &mut self,
    ) -> Result<p11scope_ebpf_common::InstanceRecord, crate::attach::BirthRowError> {
        Ok(self.row)
    }

    fn read_admission_control(
        &mut self,
    ) -> Result<p11scope_ebpf_common::JournalAdmissionControl, crate::attach::BirthRowError> {
        Ok(self.control)
    }
}

/// Failure-injecting reader: a missing side reads back unreadable
/// (map error, short buffer). Only the ERROR is injected; a
/// present side carries real published bytes.
struct FaultyRows {
    row: Option<p11scope_ebpf_common::InstanceRecord>,
    control: Option<p11scope_ebpf_common::JournalAdmissionControl>,
}

impl crate::attach::BirthRowReader for FaultyRows {
    fn read_marker_row(
        &mut self,
    ) -> Result<p11scope_ebpf_common::InstanceRecord, crate::attach::BirthRowError> {
        self.row.ok_or(crate::attach::BirthRowError::Unreadable)
    }

    fn read_admission_control(
        &mut self,
    ) -> Result<p11scope_ebpf_common::JournalAdmissionControl, crate::attach::BirthRowError> {
        self.control.ok_or(crate::attach::BirthRowError::Unreadable)
    }
}

/// One watched-file load through the PRODUCTION scan protocol.
/// The I/O values enter through `acquire_test_scan` (the same
/// seam every router test uses: no userspace-runnable producer
/// exists for BPF map scans — the live path is `scan_image`,
/// UNRUN here), and the proof still passes all of `scan_with`'s
/// checks before the real router joins it.
const SCAN_FILE: u32 = 3;
const SCAN_BASE: u64 = 0x8000_0000;

fn scan_ranges_full() -> Vec<crate::discovery::instances::MapRange> {
    use crate::discovery::instances::MapRange;
    vec![
        MapRange::new(SCAN_BASE, SCAN_BASE + 0x1000, 0, false),
        MapRange::new(SCAN_BASE + 0x1000, SCAN_BASE + 0x2000, 0x1000, true),
        MapRange::new(SCAN_BASE + 0x2000, SCAN_BASE + 0x3000, 0x2000, false),
    ]
}

fn absence_maps_entry(
    start: u64,
    end: u64,
    major: u64,
    minor: u64,
    inode: u64,
) -> scopekit_procfs::maps::MapEntry {
    scopekit_procfs::maps::MapEntry {
        start,
        end,
        file_offset: 0,
        permissions: *b"r-xp",
        device: scopekit_procfs::maps::Device { major, minor },
        inode,
        raw_path: None,
    }
}

/// A complete process enumeration with no watched-provider
/// mapping: exe/libc/stack-style entries under unrelated
/// identities.
fn absence_entries_free() -> Vec<scopekit_procfs::maps::MapEntry> {
    vec![
        absence_maps_entry(0x400000, 0x401000, 8, 2, 1001),
        absence_maps_entry(0x7f00_0000, 0x7f00_1000, 8, 2, 2002),
        absence_maps_entry(0x7fff_0000, 0x7fff_1000, 0, 0, 0),
    ]
}

/// The mremap shape: the SAME file-backed watched mapping moved
/// to disjoint addresses. Identity decides, never addresses: this
/// enumeration is not provider-free.
fn absence_entries_mremapped() -> Vec<scopekit_procfs::maps::MapEntry> {
    let mut entries = absence_entries_free();
    entries.push(absence_maps_entry(
        SCAN_BASE + 0x50000,
        SCAN_BASE + 0x51000,
        8,
        1,
        999,
    ));
    entries
}

fn absence_watched_keys() -> Vec<scopekit_procfs::maps::ObjectKey> {
    vec![scopekit_procfs::maps::ObjectKey {
        device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
        inode: 999,
    }]
}

fn absence_watched_identity() -> crate::discovery::instances::MappedFileIdentity {
    crate::discovery::instances::MappedFileIdentity {
        dev: 0x801,
        ino: 999,
    }
}

/// One sealed negative witness through the PRODUCTION absence
/// protocol: the enumeration, attach cell and confirmation enter
/// through `acquire_test_absence` (the same seam shape every
/// scan test uses), and the witness still passes all of
/// `prove_absence_with`'s checks. Confirmation matches the
/// watched identity (a moved mapping confirms; a provider-free
/// enumeration consults no candidate at all).
fn absence_proof(
    domain: NativeDomainId,
    cookie: u64,
    file_slot: u32,
    local: u64,
    attach: u64,
    entries: Vec<scopekit_procfs::maps::MapEntry>,
    fence: u64,
) -> crate::attach::image_query::ImageAbsenceProof {
    crate::attach::image_query::acquire_test_absence(
        domain,
        ImageIdentity {
            task_cookie: cookie,
            exec_id: EXEC,
        },
        file_slot,
        crate::attach::image_query::CompleteEpochs {
            local,
            global: 0,
            fault: 0,
            sticky: 0,
            record_flags: 0,
        },
        entries,
        attach,
        absence_watched_keys(),
        absence_watched_identity(),
        |_, _| Ok(absence_watched_identity()),
        fence,
    )
    .expect("provider-free enumeration seals")
}

fn scan_proof(
    domain: NativeDomainId,
    cookie: u64,
    file_slot: u32,
    local: u64,
    ranges: Vec<crate::discovery::instances::MapRange>,
    fence: u64,
) -> crate::attach::image_query::ImageScanProof {
    scan_proof_at_fault(domain, cookie, file_slot, local, ranges, fence, 0)
}

fn scan_proof_at_fault(
    domain: NativeDomainId,
    cookie: u64,
    file_slot: u32,
    local: u64,
    ranges: Vec<crate::discovery::instances::MapRange>,
    fence: u64,
    fault: u64,
) -> crate::attach::image_query::ImageScanProof {
    crate::attach::image_query::acquire_test_scan(
        domain,
        ImageIdentity {
            task_cookie: cookie,
            exec_id: EXEC,
        },
        file_slot,
        crate::attach::image_query::CompleteEpochs {
            local,
            global: 0,
            fault,
            sticky: 0,
            record_flags: 0,
        },
        ranges,
        fence,
    )
    .expect("stable scan seals")
}

fn scan_router(domain: NativeDomainId) -> crate::discovery::instances::InstanceRouter {
    crate::discovery::instances::InstanceRouter::new(
        domain,
        crate::discovery::instances::RouterLimits::default(),
    )
}

#[test]
fn object_journal_session_bindings_are_genuine() {
    // C1: no scripted() binding constructors anywhere in this
    // module — happy-path bindings traverse the coordinator's real
    // bind proof, and refusal crosses are genuine bindings paired
    // against foreign admissions (never fabricated namings).
    let source =
        crate::test_support::split_sources::read_enumerated("src/semantics_objects/journal.rs");
    // The needle is assembled so this probe does not trip on its
    // own mention of the constructor it forbids.
    let needle = ["SemanticCallerBinding", "scripted"].join("::");
    assert!(
        !source.contains(&needle),
        "scripted bindings remain in the journal module"
    );
}

#[test]
fn unjournaled_normalization_precedes_adapter_sightings_and_key_accounting() {
    use p11scope_ebpf_common::object_journal::{JOURNAL_END_UNJOURNALED, pack_compact_end};
    // Composed decoder/adapter coverage only: no producer, live Session,
    // kernel Q attestation or semantic object-tail authority is activated.
    for absent in [false, true] {
        let begin = begin_bytes(
            1,
            1,
            function_id(if absent { "C_Sign" } else { "C_CreateObject" }),
            0,
        );
        let full = if absent {
            end_bytes_absent(&begin, 0, ENTRY_NS + 100)
        } else {
            end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 100)
        };
        for compact in [false, true] {
            let mut wire = if compact {
                pack_compact_end(1, 1, full[5], &full[24..])
                    .unwrap()
                    .to_vec()
            } else {
                full.to_vec()
            };
            wire[5] |= JOURNAL_END_UNJOURNALED;
            wire[8..24].fill(0);
            for bounded in [false, true] {
                let mut scene = Scene::new(image_default());
                let _proof = scene.attest();
                scene.bind_session_drain();
                let keys_before = scene.adapter.domains.keys.len();
                assert!(scene.adapter.domains.sightings.is_empty());
                if bounded {
                    let mut drain = crate::events::EventDrain::over_test_domain(
                        BusyScript::new(vec![wire.clone()]),
                        scene.retained_events.id(),
                    );
                    assert_eq!(
                        scene.drain_bounded_to(&mut drain, 8).unwrap(),
                        (false, false)
                    );
                    assert_eq!(drain.malformed(), 0);
                    assert_eq!(
                        crate::events::BoundedRecordSource::consumer(drain.source()),
                        8
                    );
                } else {
                    let mut drain = crate::events::EventDrain::over_test_domain(
                        crate::events::ScriptedRecords::records([wire.clone()], 1),
                        scene.retained_events.id(),
                    );
                    let collection = scene.adapter.collect_from_drain(
                        &mut drain,
                        &scene.descriptors,
                        Some(1),
                        &ScriptedFaultCell::steady(0),
                        scene.fixture.h0_allocated_below(),
                    );
                    assert_eq!((collection.ingested, collection.ordinary), (0, 1));
                    assert_eq!(collection.malformed_delta, 0);
                    assert_eq!(collection.discarded_delta, 0);
                }
                assert_eq!(scene.adapter.stream.consumed_through, 1);
                let sighting = scene.adapter.domains.sightings.get(&(COOKIE, EXEC)).unwrap();
                assert_eq!(sighting.first_seen, 1);
                assert_eq!(sighting.first_affecting, Some(1));
                assert_eq!(scene.adapter.domains.sightings.len(), 1);
                assert_eq!(scene.adapter.domains.keys.len(), keys_before);
                assert!(scene.adapter.staged.open.is_empty());
                assert!(scene.adapter.thread_order.floors.is_empty());
                assert!(scene.adapter.thread_order.physical_return_floors.is_empty());
                assert!(scene.adapter.staged.refused.is_empty());
                assert!(!scene.adapter.is_tainted((COOKIE, EXEC)));
            }
        }
    }
}

#[test]
fn joint_ordinary_async_target_cannot_make_a_quiet_sighting() {
    // target_function names an async target argument, not this
    // physical endpoint. Trusting it could hide affecting history
    // underneath an absence birth cut before any H3 admission.
    let mut scene = Scene::new(image_default());
    let begin = begin_bytes(1, 1, function_id("C_Sign"), 0);
    let mut event = ordinary_for(&begin, 0);
    event.target_function = function_id("C_GetInfo");
    scene.ingest_ordinary(event);
    let sighting = scene.adapter.domains.sightings.get(&(COOKIE, EXEC)).unwrap();
    assert_eq!(sighting.first_seen, 1);
    assert_eq!(
        sighting.first_affecting,
        Some(1),
        "unadmitted ordinary input cannot be narrowed by an async target argument",
    );
}

#[test]
fn joint_key_binding_precedes_ingest_without_claiming_original_start() {
    let mut scene = Scene::new(image_default());
    let begin = begin_bytes(1, 1, function_id("C_CreateObject"), 0);
    let end = end_bytes(
        &begin,
        p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE,
        0,
        ENTRY_NS + 100,
    );
    let JournalRecord::End(end) = decode_journal_record(&end, &scene.descriptors).unwrap() else {
        panic!("END");
    };
    let admitted = scene
        .fixture
        .admit_original_event("C_CreateObject", end.payload_base().event);
    let proof = scene.adapter.bind_admitted_key(&admitted).unwrap();
    assert_eq!(
        scene.adapter.claim_store.claim_counts, 0,
        "binding grants no invocation claim"
    );
    assert!(scene.adapter.staged.open.is_empty());
    scene.ingest(&begin);
    assert_eq!(scene.adapter.attest_key(&admitted).unwrap(), proof);
    assert_eq!(
        scene.adapter.claim_store.claim_counts, 1,
        "normal attestation claims after the original START"
    );
}

/// One cost scene with `retained` staged begins: the first 4,096 fill
/// the open table, the rest (up to 1,024) the refused shelf. Every
/// disposition is pinned, so the setup cannot silently degrade.
fn keepup_scene_with_retained(retained: usize) -> Scene {
    assert!(
        retained <= 5_120,
        "the refused shelf refuses to taint past 5,120"
    );
    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    for thread in 1..=retained as u64 {
        let begin = begin_bytes(thread, 1, create, 0);
        let expected = if thread <= 4_096 {
            JournalDisposition::BeginAdmitted
        } else {
            JournalDisposition::BeginRefusedCapacity
        };
        assert_eq!(scene.ingest(&begin), expected);
    }
    assert_eq!(scene.adapter.staged.open.len(), retained.min(4_096));
    assert_eq!(scene.adapter.staged.refused.len(), retained.saturating_sub(4_096));
    scene
}

/// File `n` paired claims against the scene's retained begins: bare
/// attests queue the admissions, then pairing binds each to its
/// retained fingerprint and files its claim.
fn keepup_attest_paired(scene: &mut Scene, n: usize) {
    for _ in 0..n {
        scene.attest();
    }
    scene.prepare_claims();
}
