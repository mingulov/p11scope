
#[test]
fn wound_down_shell_lane_yields_no_native_session() {
    // DR37 A→B: a shell lane never owned a native Session, so its
    // wind-down yields nothing to prove — without a gap and without
    // touching BPF.
    let fixture = ProviderFixture::new();
    let lane = AttestedSemanticLane::start(
        fixture.subset(),
        &crate::attach::Scope::Pid(std::process::id()),
        crate::attach::BackendSelection::Auto,
    )
    .expect("shell lane starts");
    let session = lane
        .into_wound_down_session(&|| false, &mut std::io::sink())
        .expect("shell lane winds down");
    assert!(
        session.is_none(),
        "a shell lane owns no native session to prove"
    );
}

#[test]
fn unavailable_admission_errors_carry_finite_site_labels() {
    use crate::inventory_semantics::{AdmissionPreparationError, AdmissionUnavailableSite as Site};
    let labeled = [
        (Site::RefreshTestSeam, "refresh_test_seam"),
        (Site::RefreshNoLive, "refresh_no_live"),
        (Site::RefreshFinishedOrGated, "refresh_finished_or_gated"),
        (Site::RefreshCollectionIo, "refresh_collection_io"),
        (Site::RefreshFailed, "refresh_failed"),
        (Site::NoReceipt, "no_receipt"),
        (
            Site::ProviderSubjectUnavailable,
            "provider_subject_unavailable",
        ),
        (Site::CollectedRefreshInvalid, "collected_refresh_invalid"),
        (Site::CollectedQInvalid, "collected_q_invalid"),
    ];
    let mut seen = std::collections::BTreeSet::new();
    for (site, expected) in labeled {
        assert_eq!(site.label(), expected);
        assert!(seen.insert(expected), "duplicate label {expected}");
        let error = AdmissionPreparationError::unavailable(site);
        assert_eq!(
            error.to_string(),
            format!("semantic_unavailable:{expected}")
        );
        assert_eq!(error.refusal(), SemanticRefusal::Unavailable);
        assert_eq!(error.site(), Some(site));
        assert_eq!(
            error.is_deferral(),
            site == Site::NoReceipt,
            "only a missing receipt defers; {expected} stays a refusal"
        );
    }
    // The remaining bare refusal passes through with no site attached.
    let refusal = SemanticRefusal::ProviderStorage;
    let error = AdmissionPreparationError::refused(refusal);
    assert_eq!(error.to_string(), refusal.code());
    assert_eq!(error.refusal(), refusal);
    assert_eq!(error.site(), None);
    assert!(!error.is_deferral(), "a bare refusal never defers");
    // Wrapped sited refusals keep their sites through the wrapper.
    for (sited, expected) in [
        (
            SemanticRefusal::Attachment(AttachmentSite::SealSlot),
            "semantic_attachment_refused:seal_slot",
        ),
        (
            SemanticRefusal::ProviderInstanceUnproven(UnprovenSite::SealWatchedMissing),
            "provider_instance_unproven:seal_watched_missing",
        ),
    ] {
        let error = AdmissionPreparationError::refused(sited);
        assert_eq!(error.to_string(), expected);
        assert_eq!(error.refusal(), sited);
        assert_eq!(error.site(), None);
        assert!(!error.is_deferral(), "a bare refusal never defers");
    }
    // A bare Unavailable (no site) is not a deferral either.
    assert!(!AdmissionPreparationError::refused(SemanticRefusal::Unavailable).is_deferral());
}

// B17 W2 RED: the batch must carry the disclosure quadrant of the tick
// report — the drained `instance_reload_not_excluded` identities plus the
// capture-monotonic count snapshots — instead of swallowing them at
// `into_parts`. A disclosure-only batch is evidence, never quiet.
#[test]
fn batch_carries_reload_disclosure_and_count_snapshots() {
    use crate::discovery::instances::{InstanceId, RELOAD_NOT_EXCLUDED_LABEL};
    use crate::semantic_capture::{ReloadNotExcludedReport, TickReport};
    use p11scope_ebpf_common::ImageIdentity;

    let conv = ConversionScene::new();
    let domain = conv.detailed();
    let image = ImageIdentity {
        task_cookie: 0x51,
        exec_id: 7,
    };
    let mut report = TickReport::default();
    report.reload_not_excluded.push(ReloadNotExcludedReport {
        label: RELOAD_NOT_EXCLUDED_LABEL,
        image,
        file_slot: 3,
        ids: vec![InstanceId::from_raw(1)],
    });
    report.continued_across_global = 4;
    report.joined_across_global = 2;
    let batch = SemanticBatch::from_tick_report(domain, report, Vec::new(), 100)
        .expect("a disclosed batch respects lane bounds");
    assert_eq!(batch.reload_not_excluded().len(), 1);
    let carried = &batch.reload_not_excluded()[0];
    assert_eq!(carried.label, "instance_reload_not_excluded");
    assert_eq!(carried.image, image);
    assert_eq!(carried.file_slot, 3);
    assert_eq!(carried.ids, vec![InstanceId::from_raw(1)]);
    assert_eq!(batch.continued_across_global(), 4);
    assert_eq!(batch.joined_across_global(), 2);
    assert!(!batch.is_empty(), "a disclosure is evidence, never quiet");
}

// B17 W2 control twin: no disclosure in means no disclosure out, and a
// quiet report still stages a quiet batch.
#[test]
fn batch_without_disclosure_stays_quiet() {
    use crate::semantic_capture::TickReport;

    let conv = ConversionScene::new();
    let domain = conv.detailed();
    let batch = SemanticBatch::from_tick_report(domain, TickReport::default(), Vec::new(), 100)
        .expect("a quiet batch respects lane bounds");
    assert!(batch.reload_not_excluded().is_empty());
    assert_eq!(batch.continued_across_global(), 0);
    assert_eq!(batch.joined_across_global(), 0);
    assert!(batch.is_empty());
}

// The collected Stop union appends the stop report's disclosure
// quadrant onto the accumulator's and maxes the count snapshots.
#[test]
fn stop_merge_appends_reload_disclosures_and_maxes_snapshots() {
    use crate::discovery::instances::{InstanceId, MAX_INSTANCES, RELOAD_NOT_EXCLUDED_LABEL};
    use crate::semantic_capture::{
        Invalidation, InvalidationScope, ReloadNotExcludedReport, TickOutcome, TickReport,
    };
    use p11scope_ebpf_common::ImageIdentity;

    let conv = ConversionScene::new();
    let domain = conv.detailed();
    let disclosure = |cookie: u64, id: u64| ReloadNotExcludedReport {
        label: RELOAD_NOT_EXCLUDED_LABEL,
        image: ImageIdentity {
            task_cookie: cookie,
            exec_id: 7,
        },
        file_slot: 3,
        ids: vec![InstanceId::from_raw(id)],
    };
    // The production accumulator holds its outcome capacity before
    // the union; the scripted one reserves it explicitly.
    let mut accumulated = TickReport::scripted(Vec::with_capacity(MAX_INSTANCES), Vec::new());
    accumulated.reload_not_excluded.push(disclosure(0x51, 1));
    accumulated.continued_across_global = 4;
    accumulated.joined_across_global = 2;
    let mut batch = SemanticBatch::from_tick_report(domain, accumulated, Vec::new(), 100)
        .expect("the accumulator respects lane bounds");
    let mut stop = TickReport::scripted(
        vec![TickOutcome::Invalidation(Invalidation::scripted(
            domain,
            InvalidationScope::CoverageFailed,
            None,
        ))],
        Vec::new(),
    );
    stop.reload_not_excluded.push(disclosure(0x52, 2));
    stop.continued_across_global = 6;
    stop.joined_across_global = 1;
    batch
        .merge_collected_stop(&mut stop)
        .expect("a bounded stop union merges");
    assert_eq!(batch.reload_not_excluded().len(), 2);
    assert_eq!(batch.continued_across_global(), 6);
    assert_eq!(batch.joined_across_global(), 2);
    assert!(
        stop.reload_not_excluded.is_empty(),
        "the union takes the stop quadrant"
    );
}

// The Stop union sheds an over-bound disclosure total instead of
// refusing the semantic merge (controller bound-semantics ruling,
// 2026-11-01: on overflow shed identities, never refuse the merge).
// The stop outcome still merges, disclosures cap at MAX_INSTANCES
// keeping the accumulator's side, the overflow counts on the
// batch's carried shed, and the count snapshots max-merge. This
// replaces the prior refusal pin the ruling overturns.
#[test]
fn stop_merge_sheds_overbound_reload_disclosures() {
    use crate::discovery::instances::{InstanceId, MAX_INSTANCES, RELOAD_NOT_EXCLUDED_LABEL};
    use crate::semantic_capture::{
        Invalidation, InvalidationScope, ReloadNotExcludedReport, TickOutcome, TickReport,
    };
    use p11scope_ebpf_common::ImageIdentity;

    let conv = ConversionScene::new();
    let domain = conv.detailed();
    let disclosure = |cookie: u64| ReloadNotExcludedReport {
        label: RELOAD_NOT_EXCLUDED_LABEL,
        image: ImageIdentity {
            task_cookie: cookie,
            exec_id: 7,
        },
        file_slot: 3,
        ids: vec![InstanceId::from_raw(cookie + 1)],
    };
    // The production accumulator holds its outcome capacity before
    // the union; the scripted one reserves it explicitly.
    let mut accumulated = TickReport::scripted(Vec::with_capacity(MAX_INSTANCES), Vec::new());
    accumulated.reload_not_excluded = (0..MAX_INSTANCES as u64).map(disclosure).collect();
    accumulated.continued_across_global = 4;
    accumulated.joined_across_global = 2;
    let mut batch = SemanticBatch::from_tick_report(domain, accumulated, Vec::new(), 100)
        .expect("a full accumulator respects lane bounds");
    let mut stop = TickReport::scripted(
        vec![TickOutcome::Invalidation(Invalidation::scripted(
            domain,
            InvalidationScope::CoverageFailed,
            None,
        ))],
        Vec::new(),
    );
    stop.reload_not_excluded.push(disclosure(10_000));
    stop.continued_across_global = 9;
    stop.joined_across_global = 1;
    batch
        .merge_collected_stop(&mut stop)
        .expect("an over-bound disclosure total sheds, never refuses");
    assert_eq!(
        batch.reload_not_excluded().len(),
        MAX_INSTANCES,
        "the union caps at the batch bound"
    );
    assert_eq!(
        batch.reload_not_excluded()[0].image.task_cookie,
        0,
        "the union keeps the accumulator's side"
    );
    assert_eq!(
        batch.reload_not_excluded()[MAX_INSTANCES - 1]
            .image
            .task_cookie,
        MAX_INSTANCES as u64 - 1,
        "the overflow sheds the incoming tail"
    );
    assert_eq!(batch.continued_across_global(), 9);
    assert_eq!(batch.joined_across_global(), 2);
    assert_eq!(
        batch.reload_shed(),
        1,
        "the shed tail counts on the carried shed"
    );
    assert!(
        stop.reload_not_excluded.is_empty(),
        "the union takes the stop quadrant"
    );
}

// The Stop union carries the stop report's take-drain shed onto the
// batch: a stop appended after staging still discloses its shed at
// the stop drain instead of dropping the count.
#[test]
fn stop_merge_carries_take_refresh_shed() {
    use crate::semantic_capture::{Invalidation, InvalidationScope, TickOutcome, TickReport};

    let conv = ConversionScene::new();
    let domain = conv.detailed();
    let mut batch = SemanticBatch::from_tick_report(
        domain,
        TickReport::scripted(Vec::with_capacity(2), Vec::new()),
        Vec::new(),
        100,
    )
    .expect("the accumulator respects lane bounds");
    let mut stop = TickReport::scripted(
        vec![TickOutcome::Invalidation(Invalidation::scripted(
            domain,
            InvalidationScope::CoverageFailed,
            None,
        ))],
        Vec::new(),
    );
    stop.take_refresh_shed = 4;
    stop.take_refresh_stale = 6;
    batch
        .merge_collected_stop(&mut stop)
        .expect("a bounded stop union merges");
    assert_eq!(
        batch.take_refresh_shed(),
        4,
        "the union carries the stop shed"
    );
    assert_eq!(
        batch.take_refresh_stale(),
        6,
        "the union carries the stop stale count"
    );
    assert_eq!(stop.take_refresh_shed, 0, "the union takes the stop shed");
}

// ==== Typed attachment-refusal sites (v074) ====
// Every `SemanticRefusal::Attachment` producer names its exact site in a
// finite vocabulary, rendered as `semantic_attachment_refused:<site>` in gap
// reasons and verbose text. One killing test per site below.

use crate::inventory_semantics::AttachmentSite;
use crate::inventory_semantics::UnprovenSite;

/// The full site vocabulary renders exactly, and the base code is unchanged.
#[test]
fn attachment_site_labels_are_finite_and_stable() {
    use crate::inventory_semantics::AttachmentSite::*;
    let table = [
        (SealMint, "seal_mint"),
        (SealDomainPolicy, "seal_domain_policy"),
        (SealPlanSlot, "seal_plan_slot"),
        (SealRetained, "seal_retained"),
        (SealCountOnly, "seal_count_only"),
        (SealSlot, "seal_slot"),
        (SealEntrySide, "seal_entry_side"),
        (SealReturnSide, "seal_return_side"),
        (SealAbi, "seal_abi"),
        (SealPath, "seal_path"),
        (FreezeDomain, "freeze_domain"),
        (FrozenSlot, "frozen_slot"),
        (SessionJournalPrepare, "session_journal_prepare"),
        (SessionFactory, "session_factory"),
        (SessionObjectDecode, "session_object_decode"),
        (SessionNativeDomain, "session_native_domain"),
        (LiveRevalidate, "live_revalidate"),
        (AdmissionRevalidate, "admission_revalidate"),
        (JointDomain, "joint_domain"),
        (JointAbsenceSlot, "joint_absence_slot"),
        (SelectedConversion, "selected_conversion"),
        (SelectedBeforeLinks, "selected_before_links"),
        (SelectedRetaining, "selected_retaining"),
        (SelectedScripted, "selected_scripted"),
    ];
    assert_eq!(table.len(), 24, "the vocabulary holds still");
    for (site, label) in table {
        assert_eq!(site.label(), label);
        assert_eq!(
            SemanticRefusal::Attachment(site).to_string(),
            format!("semantic_attachment_refused:{label}"),
            "the gap reason carries the site"
        );
        assert_eq!(
            SemanticRefusal::Attachment(site).code(),
            "semantic_attachment_refused",
            "the base code is unchanged"
        );
    }
}

/// A failed attach-generation mint refuses as the mint site, never silently.
#[test]
fn attachment_site_seal_mint_failure_names_the_mint() {
    let fixture = ProviderFixture::new();
    let subset = fixture.subset();
    let (retained, sides) = fixture.inputs(&subset);
    let domain = crate::attach::capture::NativeDomainId::mint();
    let programs = BTreeSet::from(["p11_entry", "p11_return", "task_newtask"]);
    // Non-vacuity: the same inputs seal with a working mint.
    let sealed = super::seal_attached_subset_from_programs(
        fixture.subset(),
        domain,
        CapturePolicy::Allowlisted,
        Ok(crate::kinds::DESCRIPTORS.to_vec()),
        &retained,
        &sides,
        |id| fixture.watched(id),
        &programs,
        || Ok(41),
    );
    assert!(sealed.is_ok(), "the twin seals: {sealed:?}");
    let refused = super::seal_attached_subset_from_programs(
        subset,
        domain,
        CapturePolicy::Allowlisted,
        Ok(crate::kinds::DESCRIPTORS.to_vec()),
        &retained,
        &sides,
        |id| fixture.watched(id),
        &programs,
        || Err(anyhow::anyhow!("attach cell unreadable")),
    );
    assert!(
        matches!(
            refused,
            Err(SemanticRefusal::Attachment(AttachmentSite::SealMint))
        ),
        "a failed mint names its site: {refused:?}"
    );
}

/// A foreign domain and a non-allowlisted policy both refuse at the seal gate.
#[test]
fn attachment_site_seal_domain_policy_names_the_gate() {
    let fixture = ProviderFixture::new();
    let sealed = seal_fixture(&fixture);
    let foreign = crate::attach::capture::NativeDomainId::mint();
    assert_eq!(
        sealed.receipt.validate_with(
            foreign,
            CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &sealed.retained,
            &sealed.sides,
            |id| fixture.watched(id),
            &BTreeSet::new(),
        ),
        Err(SemanticRefusal::Attachment(
            AttachmentSite::SealDomainPolicy
        )),
        "a foreign domain names the seal gate"
    );
    assert_eq!(
        sealed.receipt.validate_with(
            sealed.domain,
            CapturePolicy::AggregateOnly,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &sealed.retained,
            &sealed.sides,
            |id| fixture.watched(id),
            &BTreeSet::new(),
        ),
        Err(SemanticRefusal::Attachment(
            AttachmentSite::SealDomainPolicy
        )),
        "a non-allowlisted policy names the seal gate"
    );
}

/// A required index with no plan slot names its site.
#[test]
fn attachment_site_seal_plan_slot_missing_names_the_site() {
    let fixture = ProviderFixture::new();
    let subset = fixture.subset();
    let object = *subset.required().keys().next().unwrap();
    let bad = AttestedSubset::scripted(
        subset.plan().clone(),
        subset.pins().clone(),
        BTreeMap::from([(object, BTreeSet::from([u32::MAX]))]),
    );
    let (retained, sides) = fixture.inputs(&subset);
    let domain = crate::attach::capture::NativeDomainId::mint();
    let refused = seal_attached_subset_with(
        bad,
        domain,
        CapturePolicy::Allowlisted,
        Ok(crate::kinds::DESCRIPTORS.to_vec()),
        &retained,
        &sides,
        |id| fixture.watched(id),
    );
    assert!(
        matches!(
            refused,
            Err(SemanticRefusal::Attachment(AttachmentSite::SealPlanSlot))
        ),
        "a required index outside the plan names its site: {refused:?}"
    );
}

/// A required index with no retained static target names its site.
#[test]
fn attachment_site_seal_retained_missing_names_the_site() {
    let fixture = ProviderFixture::new();
    let sealed = seal_fixture(&fixture);
    let index = *sealed.retained.keys().next().unwrap();
    let mut retained = sealed.retained.clone();
    retained.remove(&index);
    assert_eq!(
        sealed.receipt.validate_with(
            sealed.domain,
            CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &retained,
            &sealed.sides,
            |id| fixture.watched(id),
            &BTreeSet::new(),
        ),
        Err(SemanticRefusal::Attachment(AttachmentSite::SealRetained)),
        "a required index without retained facts names its site"
    );
}

/// A switched slot that kept its semantic descriptor names its site.
#[test]
fn attachment_site_seal_count_only_names_the_site() {
    let fixture = ProviderFixture::new();
    let sealed = seal_fixture(&fixture);
    let index = *sealed.retained.keys().next().unwrap();
    assert_ne!(
        sealed.retained.get(&index).unwrap().slot.descriptor_index,
        0,
        "the retained slot stays semantic"
    );
    assert_eq!(
        sealed.receipt.validate_with(
            sealed.domain,
            CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &sealed.retained,
            &sealed.sides,
            |id| fixture.watched(id),
            &BTreeSet::from([index]),
        ),
        Err(SemanticRefusal::Attachment(AttachmentSite::SealCountOnly)),
        "a switched semantic slot names its site"
    );
}

/// A retained slot that disagrees with the plan names its site.
#[test]
fn attachment_site_seal_slot_mismatch_names_the_site() {
    let fixture = ProviderFixture::new();
    let sealed = seal_fixture(&fixture);
    let index = *sealed.retained.keys().next().unwrap();
    let mut retained = sealed.retained.clone();
    retained.get_mut(&index).unwrap().slot.file_offset += 1;
    assert_eq!(
        sealed.receipt.validate_with(
            sealed.domain,
            CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &retained,
            &sealed.sides,
            |id| fixture.watched(id),
            &BTreeSet::new(),
        ),
        Err(SemanticRefusal::Attachment(AttachmentSite::SealSlot)),
        "a forged retained slot names its site"
    );
}

/// A required slot without its owned entry side names its site.
#[test]
fn attachment_site_seal_entry_side_missing_names_the_site() {
    let fixture = ProviderFixture::new();
    let sealed = seal_fixture(&fixture);
    let index = *sealed.retained.keys().next().unwrap();
    let mut sides = sealed.sides.clone();
    assert!(
        sides.remove(&(index, ProbeSide::Entry)),
        "the fixture owns the entry side"
    );
    assert_eq!(
        sealed.receipt.validate_with(
            sealed.domain,
            CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &sealed.retained,
            &sides,
            |id| fixture.watched(id),
            &BTreeSet::new(),
        ),
        Err(SemanticRefusal::Attachment(AttachmentSite::SealEntrySide)),
        "a missing entry side names its site"
    );
}

/// A required slot without its owned return side names its site.
#[test]
fn attachment_site_seal_return_side_missing_names_the_site() {
    let fixture = ProviderFixture::new();
    let sealed = seal_fixture(&fixture);
    let index = *sealed.retained.keys().next().unwrap();
    let mut sides = sealed.sides.clone();
    assert!(
        sides.remove(&(index, ProbeSide::Return)),
        "the fixture owns the return side"
    );
    assert_eq!(
        sealed.receipt.validate_with(
            sealed.domain,
            CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &sealed.retained,
            &sides,
            |id| fixture.watched(id),
            &BTreeSet::new(),
        ),
        Err(SemanticRefusal::Attachment(AttachmentSite::SealReturnSide)),
        "a missing return side names its site"
    );
}

/// A retained ABI that disagrees with the pins names its site.
#[test]
fn attachment_site_seal_abi_mismatch_names_the_site() {
    let fixture = ProviderFixture::new();
    let sealed = seal_fixture(&fixture);
    let index = *sealed.retained.keys().next().unwrap();
    let mut retained = sealed.retained.clone();
    let abi = &mut retained.get_mut(&index).unwrap().abi;
    *abi = match *abi {
        p11scope_manifest::elf::ElfAbi::Lp64 => p11scope_manifest::elf::ElfAbi::Ilp32,
        p11scope_manifest::elf::ElfAbi::Ilp32 => p11scope_manifest::elf::ElfAbi::Lp64,
    };
    assert_eq!(
        sealed.receipt.validate_with(
            sealed.domain,
            CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &retained,
            &sealed.sides,
            |id| fixture.watched(id),
            &BTreeSet::new(),
        ),
        Err(SemanticRefusal::Attachment(AttachmentSite::SealAbi)),
        "a forged retained ABI names its site"
    );
}

/// A retained attach path that disagrees with the pins names its site.
#[test]
fn attachment_site_seal_path_mismatch_names_the_site() {
    let fixture = ProviderFixture::new();
    let sealed = seal_fixture(&fixture);
    let index = *sealed.retained.keys().next().unwrap();
    let mut retained = sealed.retained.clone();
    retained.get_mut(&index).unwrap().path.push("forged");
    assert_eq!(
        sealed.receipt.validate_with(
            sealed.domain,
            CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &retained,
            &sealed.sides,
            |id| fixture.watched(id),
            &BTreeSet::new(),
        ),
        Err(SemanticRefusal::Attachment(AttachmentSite::SealPath)),
        "a forged retained path names its site"
    );
}

/// Freezing an object table against a foreign domain names its site.
#[test]
fn attachment_site_freeze_domain_mismatch_names_the_site() {
    let fixture = ProviderFixture::new();
    let sealed = seal_fixture(&fixture);
    let foreign = crate::attach::capture::NativeDomainId::mint();
    let frozen = publish_frozen_for(foreign);
    let readback = attachment_readback_for(sealed.domain, &sealed.retained, &sealed.sides);
    assert_eq!(
        sealed
            .receipt
            .freeze_object_table_with(frozen, readback, |id| fixture.watched(id))
            .err(),
        Some(SemanticRefusal::Attachment(AttachmentSite::FreezeDomain)),
        "a foreign freeze domain names its site"
    );
}

/// An eligibility query outside the frozen binding names its site.
#[test]
fn attachment_site_frozen_slot_unknown_names_the_site() {
    let fixture = ProviderFixture::new();
    let sealed = seal_fixture(&fixture);
    let frozen = publish_frozen_for(sealed.domain);
    let readback = attachment_readback_for(sealed.domain, &sealed.retained, &sealed.sides);
    let table = sealed
        .receipt
        .freeze_object_table_with(frozen, readback, |id| fixture.watched(id))
        .expect("the fixture freezes");
    let readback = attachment_readback_for(sealed.domain, &sealed.retained, &sealed.sides);
    assert_eq!(
        table.eligible_slot_with(u32::MAX, readback, |id| fixture.watched(id)),
        Err(SemanticRefusal::Attachment(AttachmentSite::FrozenSlot)),
        "a slot outside the frozen binding names its site"
    );
}

/// Every attested-start failure stage maps to its site, and a seal refusal
/// keeps its inner site through the start.
#[test]
fn attachment_site_start_attested_error_refusal_mapping() {
    use crate::attach::StartAttestedError;
    for (error, site) in [
        (
            StartAttestedError::JournalPrepare(anyhow::anyhow!("no journal object")),
            AttachmentSite::SessionJournalPrepare,
        ),
        (
            StartAttestedError::SessionFactory(anyhow::anyhow!("load refused")),
            AttachmentSite::SessionFactory,
        ),
        (
            StartAttestedError::ObjectDecode(anyhow::anyhow!("row differs")),
            AttachmentSite::SessionObjectDecode,
        ),
        (
            StartAttestedError::NativeDomain(anyhow::anyhow!("no domain")),
            AttachmentSite::SessionNativeDomain,
        ),
    ] {
        assert_eq!(
            error.refusal(),
            SemanticRefusal::Attachment(site),
            "the stage maps to its site"
        );
    }
    assert_eq!(
        StartAttestedError::Seal(SemanticRefusal::Attachment(AttachmentSite::SealSlot)).refusal(),
        SemanticRefusal::Attachment(AttachmentSite::SealSlot),
        "a seal refusal keeps its inner site through the start"
    );
}

/// The attested start wires every stage to the typed error: a dropped or
/// swapped stage mapping fails this pin.
#[test]
fn attachment_site_start_attested_wiring_pins_every_stage() {
    let production = crate::test_support::split_sources::production("src/attach.rs");
    let start = production
        .split_once("pub(crate) fn start_attested(")
        .unwrap()
        .1
        .split_once("fn semantic_descriptors(")
        .unwrap()
        .0;
    for marker in [
        "StartAttestedError::JournalPrepare",
        "StartAttestedError::SessionFactory",
        "StartAttestedError::ObjectDecode",
        "StartAttestedError::NativeDomain",
        "StartAttestedError::Seal",
    ] {
        assert!(
            start.contains(marker),
            "the attested start wires {marker}: {start}"
        );
    }
}

/// The selected pre-link failure names its site.
#[test]
fn attachment_site_selected_scripted_names_the_site() {
    let failure = crate::attach::selected_detailed::SelectedPreparationFailure::scripted_unproved();
    assert_eq!(
        failure.semantic_refusal(),
        SemanticRefusal::Attachment(AttachmentSite::SelectedScripted),
        "the scripted unproved failure names its site"
    );
    assert_eq!(
        failure.cleanup_status(),
        crate::attach::selected_detailed::SelectedCleanupStatus::Unproved
    );
}

/// A binding refusal that wraps an attachment refusal renders the site.
#[test]
fn attachment_site_binding_refusal_renders_the_site() {
    use crate::discovery::engine::inventory_coordinator::semantics::SemanticBindingRefusal;
    assert_eq!(
        SemanticBindingRefusal::OwnerRefused(SemanticRefusal::Attachment(AttachmentSite::SealSlot))
            .to_string(),
        "semantic_attachment_refused:seal_slot",
        "the admission gap carries the site"
    );
    assert_eq!(
        SemanticBindingRefusal::Capacity.to_string(),
        "capacity",
        "unwrapped variants keep their code"
    );
}

/// Session-gated sites (no Session exists without BPF): pin the exact site
/// marker in each check's body, so a swapped site fails the pin.
#[test]
fn attachment_site_session_gated_checks_pin_their_sites() {
    let semantics = crate::test_support::split_sources::read("src/inventory/semantics.rs");
    let from_live_owner = semantics
        .split_once("fn from_live_owner(")
        .unwrap()
        .1
        .split_once("fn mark_startup_failed(")
        .unwrap()
        .0;
    assert!(
        from_live_owner.contains("AttachmentSite::LiveRevalidate"),
        "the live-owner revalidation names its site: {from_live_owner}"
    );
    let subject = semantics
        .split_once("fn current_provider_subject")
        .unwrap()
        .1
        .split_once("fn validate_current_provider_subject")
        .unwrap()
        .0;
    assert_eq!(
        subject
            .matches("AttachmentSite::AdmissionRevalidate")
            .count(),
        2,
        "both revalidation legs name the admission site: {subject}"
    );
    let joint = crate::test_support::split_sources::read("src/inventory/semantics/joint.rs");
    let with_native = joint.split_once("fn with_native").unwrap().1;
    let with_native = with_native
        .split_once("impl AttestedSemanticLane")
        .unwrap()
        .0;
    assert!(
        with_native.contains("AttachmentSite::JointDomain"),
        "the joint domain check names its site"
    );
    let machine =
        crate::test_support::split_sources::read("src/inventory/semantics/joint/machine.rs");
    assert!(
        machine.contains("AttachmentSite::JointAbsenceSlot"),
        "the joint absence check names its site"
    );
    let selected = crate::test_support::split_sources::read("src/inventory/semantics/selected.rs");
    let conversion = selected
        .split_once("fn from_closed_native(")
        .unwrap()
        .1
        .split_once("fn identity(")
        .unwrap()
        .0;
    assert!(
        conversion.contains("AttachmentSite::SelectedConversion"),
        "the selected conversion check names its site: {conversion}"
    );
    let failure =
        crate::test_support::split_sources::read("src/attach/selected_detailed/failure.rs");
    let retaining = failure.split_once("fn retaining(").unwrap().1;
    let retaining = retaining
        .split_once("fn from_factory_rejection(")
        .unwrap()
        .0;
    assert!(
        retaining.contains("AttachmentSite::SelectedRetaining"),
        "the retaining failure names its site: {retaining}"
    );
}

// ==== Typed instance-proof sites (v074) ====
// Every `SemanticRefusal::ProviderInstanceUnproven` producer names its exact
// site, rendered as `provider_instance_unproven:<site>`. One killing test
// per site below.

/// The full unproven vocabulary renders exactly, base code unchanged.
#[test]
fn unproven_site_labels_are_finite_and_stable() {
    use crate::inventory_semantics::UnprovenSite::*;
    let table = [
        (SealPinsChanged, "seal_pins_changed"),
        (SealWatchedMissing, "seal_watched_missing"),
        (SealTargetMismatch, "seal_target_mismatch"),
        (AdmissionValidation, "admission_validation"),
        (AdmissionSubject, "admission_subject"),
        (AdmissionNoModule, "admission_no_module"),
    ];
    assert_eq!(table.len(), 6, "the vocabulary holds still");
    for (site, label) in table {
        assert_eq!(site.label(), label);
        assert_eq!(
            SemanticRefusal::ProviderInstanceUnproven(site).to_string(),
            format!("provider_instance_unproven:{label}"),
            "the gap reason carries the site"
        );
        assert_eq!(
            SemanticRefusal::ProviderInstanceUnproven(site).code(),
            "provider_instance_unproven",
            "the base code is unchanged"
        );
    }
}
