
/// Stale subset pins refuse the seal at their site.
#[test]
fn unproven_site_seal_pins_changed_names_the_site() {
    let fixture = ProviderFixture::new();
    let subset = fixture.subset();
    let (retained, sides) = fixture.inputs(&subset);
    let domain = crate::attach::capture::NativeDomainId::mint();
    // Non-vacuity: the same subset seals with fresh pins.
    let sealed = seal_attached_subset_with(
        fixture.subset(),
        domain,
        CapturePolicy::Allowlisted,
        Ok(crate::kinds::DESCRIPTORS.to_vec()),
        &retained,
        &sides,
        |id| fixture.watched(id),
    );
    assert!(sealed.is_ok(), "the twin seals: {sealed:?}");
    // A real on-disk change after pinning: the gate re-judges current
    // pins on every call, so only changed bytes (never a latch) refuse.
    {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&fixture.manifest.module_path)
            .unwrap();
        file.write_all(b"x").unwrap();
        file.sync_all().unwrap();
    }
    let refused = seal_attached_subset_with(
        subset,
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
            Err(SemanticRefusal::ProviderInstanceUnproven(
                UnprovenSite::SealPinsChanged
            ))
        ),
        "stale subset pins name their site: {refused:?}"
    );
}

/// A required object without a watched file refuses at its site.
#[test]
fn unproven_site_seal_watched_missing_names_the_site() {
    let fixture = ProviderFixture::new();
    let sealed = seal_fixture(&fixture);
    assert_eq!(
        sealed.receipt.validate_with(
            sealed.domain,
            CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &sealed.retained,
            &sealed.sides,
            |_| None,
            &BTreeSet::new(),
        ),
        Err(SemanticRefusal::ProviderInstanceUnproven(
            UnprovenSite::SealWatchedMissing
        )),
        "a missing watched file names its site"
    );
}

/// A watched target from another file refuses at its site.
#[test]
fn unproven_site_seal_target_mismatch_names_the_site() {
    let fixture = ProviderFixture::new();
    let sealed = seal_fixture(&fixture);
    // A second fixture pins a different file (different pin); its
    // watched target cannot prove this subset's provider.
    let other = ProviderFixture::new();
    let other_object = other.pins.pinned().next().unwrap().id;
    assert_eq!(
        sealed.receipt.validate_with(
            sealed.domain,
            CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &sealed.retained,
            &sealed.sides,
            |_| other.watched(other_object),
            &BTreeSet::new(),
        ),
        Err(SemanticRefusal::ProviderInstanceUnproven(
            UnprovenSite::SealTargetMismatch
        )),
        "a foreign watched target names its site"
    );
}

/// The admission-path unproven checks pin their sites in their bodies.
#[test]
fn unproven_site_admission_checks_pin_their_sites() {
    let semantics = crate::test_support::split_sources::read("src/inventory/semantics.rs");
    let admission = semantics
        .split_once("fn prepare_refreshed_caller_admission(")
        .unwrap()
        .1
        .split_once("fn current_provider_subject")
        .unwrap()
        .0;
    assert!(
        admission.contains("UnprovenSite::AdmissionValidation"),
        "the admission validation names its site"
    );
    let subject = semantics
        .split_once("fn current_provider_subject")
        .unwrap()
        .1
        .split_once("fn validate_current_provider_subject")
        .unwrap()
        .0;
    assert!(
        subject.contains("UnprovenSite::AdmissionSubject"),
        "the admission subject checks name their site"
    );
    let provider = semantics
        .split_once("fn validate_current_for_provider")
        .unwrap()
        .1
        .split_once("fn deliver_admission_receipt")
        .unwrap()
        .0;
    assert!(
        provider.contains("UnprovenSite::AdmissionNoModule"),
        "the missing-module leg names its site"
    );
}
