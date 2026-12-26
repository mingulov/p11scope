
/// Partial attach seals unlinked in both directions: either journal root
/// alone seals unlinked through the production core, and the retained
/// fact drains unlinked.
#[test]
fn sealed_partial_journal_pair_drains_unlinked() {
    for (present, generation) in [("p11_entry_journal", 47), ("p11_return_journal", 53)] {
        let scene = SealDrainScene::attest();
        let programs = BTreeSet::from(["p11_entry", "p11_return", present, "task_newtask"]);
        let minted = std::cell::Cell::new(0u32);
        let attached = scene
            .seal(&programs, || {
                minted.set(minted.get() + 1);
                Ok(generation)
            })
            .expect("a valid subset seals");
        assert!(!attached.journal_linked(), "{present} alone seals unlinked");
        assert_eq!(
            attached.generation(),
            generation,
            "the seal observes the scripted mint"
        );
        assert_eq!(minted.get(), 1, "one successful seal mints once");
        let mut cell = None;
        super::retain_sealed_linkage(&mut cell, &attached);
        assert_eq!(cell, Some(false), "retention keeps the sealed fact");
        assert!(
            !super::drain_linkage_from_sealed(cell),
            "{present} alone drains unlinked"
        );
    }
}

/// The real journal object inventory seals linked through the
/// production core: the foundation the flag-on lane builds on. In
/// builds without the journal object the twin pins the omission.
#[test]
fn sealed_real_journal_inventory_drains_linked() {
    if env!("P11SCOPE_JOURNAL_ENABLED") != "1" {
        assert!(super::journal::journal_object().is_empty());
        return;
    }
    let scene = SealDrainScene::attest();
    let journal =
        aya_obj::Object::parse(super::journal::journal_object()).expect("journal bytes parse");
    let programs: BTreeSet<&str> = journal.programs.keys().map(String::as_str).collect();
    let minted = std::cell::Cell::new(0u32);
    let attached = scene
        .seal(&programs, || {
            minted.set(minted.get() + 1);
            Ok(59)
        })
        .expect("a valid subset seals over the journal inventory");
    assert!(
        attached.journal_linked(),
        "the real journal inventory seals linked"
    );
    assert_eq!(
        attached.generation(),
        59,
        "the seal observes the scripted mint"
    );
    assert_eq!(minted.get(), 1, "one successful seal mints once");
    let mut cell = None;
    super::retain_sealed_linkage(&mut cell, &attached);
    assert_eq!(cell, Some(true), "retention keeps the sealed fact");
    assert!(
        super::drain_linkage_from_sealed(cell),
        "the journal seal drains linked"
    );
}

/// The attested factory gates a journal request before any host
/// probe or load: without the journal object the refusal names
/// the finite build reason. With the journal object the gate
/// passes — unprivileged the refusal (if any) is a later host or
/// load stage, never the build reason; privileged the session
/// starts linked with a published generation.
#[test]
fn attested_start_gates_journal_before_any_probe_or_load() {
    let (subset, _dir) = SealDrainScene::attest().into_subset();
    let scope = super::Scope::Pid(std::process::id());
    let spec = super::journal::JournalSpec { key_sizes: false };
    let attempted = super::Session::start_attested(
        subset,
        &scope,
        super::BackendSelection::Singles,
        Some(&spec),
    );
    if env!("P11SCOPE_JOURNAL_ENABLED") != "1" {
        let error = match attempted {
            Ok(_) => panic!("a journal request on a non-journal build refuses"),
            Err(error) => error,
        };
        assert!(
            format!("{error:#}").contains("journal-pair-unavailable-in-build"),
            "the refusal names the build reason: {error:#}"
        );
        return;
    }
    match attempted {
        Ok((session, attached)) => {
            assert!(attached.journal_linked(), "a journal session seals linked");
            let producers = session
                .drain_producers()
                .expect("a journal session retains producers");
            assert!(
                producers.journal_linked(),
                "a journal session drains linked"
            );
            assert!(
                attached.generation() >= 1,
                "a journal session publishes its generation"
            );
        }
        Err(error) => assert!(
            !format!("{error:#}").contains("journal-pair-unavailable-in-build"),
            "past the gate the build reason never fires: {error:#}"
        ),
    }
}

/// The attested factory threads its journal request into the
/// shared factory directly (the public start keeps its shape for
/// its other callers); a copied `None` or a lingering `Self::start`
/// call would silently drop the request.
#[test]
fn attested_start_threads_journal_into_shared_factory() {
    let production = crate::test_support::split_sources::production("src/attach.rs");
    let start = pin_body(production, "pub(crate) fn start_attested(", "\n    }\n").unwrap();
    assert!(
        start.contains("start_with_selected("),
        "start_attested threads through the shared factory: {start}"
    );
    assert!(
        !start.contains("Self::start("),
        "start_attested no longer drops its journal request: {start}"
    );
}

/// A refused instance tracking turns the seal's missing-watch
/// `ProviderInstanceUnproven` into the typed instance cause; every other
/// combination, other unproven sites included, passes through unchanged
/// (exact equality over the whole table).
#[test]
fn seal_refusal_names_the_instance_cause_only_for_unproven_providers() {
    use crate::attach::InstanceHooksCause as Cause;
    use crate::inventory_semantics::{AttachmentSite, SemanticRefusal as R, UnprovenSite};
    let missing = R::ProviderInstanceUnproven(UnprovenSite::SealWatchedMissing);
    let causes = [
        Cause::DisabledByEnv,
        Cause::AggregateOnly,
        Cause::ImageQueryUnavailable,
        Cause::ReleaseUnreadable,
        Cause::LtoKernel,
        Cause::KernelConfigUnreadable,
        Cause::HookLoad,
        Cause::HookActivation,
        Cause::SlotPublication,
    ];
    for cause in causes {
        assert_eq!(
            super::seal_refusal_with_instance_cause(missing, Some(cause)),
            R::InstanceTracking(cause),
        );
    }
    assert_eq!(
        super::seal_refusal_with_instance_cause(missing, None),
        missing,
        "an unproven provider while tracking runs keeps its own refusal"
    );
    for other in [
        R::IncompleteProvider,
        R::Descriptor,
        R::Attachment(AttachmentSite::SealSlot),
        R::Unavailable,
        R::ProviderInstanceUnproven(UnprovenSite::SealPinsChanged),
        R::ProviderInstanceUnproven(UnprovenSite::SealTargetMismatch),
        R::ProviderInstanceUnproven(UnprovenSite::AdmissionValidation),
        R::ProviderInstanceUnproven(UnprovenSite::AdmissionSubject),
        R::ProviderInstanceUnproven(UnprovenSite::AdmissionNoModule),
    ] {
        for instance in [None, Some(Cause::KernelConfigUnreadable)] {
            assert_eq!(
                super::seal_refusal_with_instance_cause(other, instance),
                other,
                "{other:?}/{instance:?} passes through"
            );
        }
    }
}

/// Wiring pin for the mapping above: the attested start routes its seal
/// refusal through `seal_refusal_with_instance_cause` with the session's
/// own typed instance cause (the behavior is pinned by the table test;
/// a live session needs BPF).
#[test]
fn start_attested_maps_seal_refusals_through_the_instance_cause() {
    let production = crate::test_support::split_sources::production("src/attach.rs");
    let start = pin_body(production, "pub(crate) fn start_attested(", "\n    }\n").unwrap();
    assert!(
        start.contains("seal_refusal_with_instance_cause(")
            && start.contains("session.proofs.instance().refused_cause()"),
        "the attested start names the instance cause on a refused seal: {start}"
    );
}

/// Ruling item 7: the native seal publishes the attach generation
/// only when the loaded object carries the journal pair (the only
/// journal loader is the flag-on lane). Ordinary seals keep
/// generation 0 with the attach cell untouched, so marker hooks
/// stop at the gated read.
#[test]
fn native_seal_publishes_generation_only_with_journal_pair() {
    let production = crate::test_support::split_sources::production("src/attach.rs");
    let native = production
        .split_once("fn seal_attached_subset_native(")
        .unwrap()
        .1
        .split_once("fn seal_attached_subset_from_programs(")
        .unwrap()
        .0;
    assert!(
        native.contains("journal_pair_present(&programs)"),
        "the mint gates on the loaded pair: {native}"
    );
    assert!(
        native.contains("mint_attach_generation()"),
        "the gated arm still mints: {native}"
    );
    assert!(
        native.contains("Ok(0)"),
        "the ungated arm keeps generation 0: {native}"
    );
}

/// B2(c): journal sessions read their marker control row back as
/// zero and freeze it before any link, matching the Detailed path.
/// The verdict over pure values is pinned in the journal tests;
/// this pins the wiring into the preparation step.
#[test]
fn journal_sessions_read_back_and_freeze_marker_control() {
    let production = crate::test_support::split_sources::production("src/attach.rs");
    let runtime = production
        .split_once("SessionPreparation::ValidateRuntime =>")
        .unwrap()
        .1
        .split_once("SessionPreparation::")
        .unwrap()
        .0;
    assert!(
        runtime.contains("instance::prepare_marker_control(&ebpf, roots)?;"),
        "the Detailed arm keeps its control preparation: {runtime}"
    );
    assert!(
        runtime.contains("journal::prepare_journal_marker_control(&ebpf)?;"),
        "the journal arm reads back and freezes its control row: {runtime}"
    );
}

/// A refused seal retains no linkage and mints nothing: the descriptor
/// refusal and the policy refusal each fail production validation before
/// the mint, keep the sealed cell empty, and drain unlinked. A valid
/// control seals through the same core in the same test.
#[test]
fn refused_seal_retains_no_linkage() {
    let programs = BTreeSet::from(["p11_entry", "p11_return", "task_newtask"]);
    let control = SealDrainScene::attest()
        .seal(&programs, || Ok(59))
        .expect("the valid control seals");
    assert!(!control.journal_linked(), "the control seals unlinked");
    for (name, policy, descriptors) in [
        (
            "descriptors",
            super::CapturePolicy::Allowlisted,
            Err(anyhow::anyhow!("scripted descriptors read failure")),
        ),
        (
            "policy",
            super::CapturePolicy::AggregateOnly,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
        ),
    ] {
        let minted = std::cell::Cell::new(0u32);
        let refused =
            SealDrainScene::attest().seal_with_inputs(&programs, policy, descriptors, || {
                minted.set(minted.get() + 1);
                Ok(61)
            });
        assert!(refused.is_err(), "the {name} refusal must refuse the seal");
        assert_eq!(minted.get(), 0, "a refused seal mints nothing");
        let cell = None;
        assert!(
            !super::drain_linkage_from_sealed(cell),
            "a refused seal drains unlinked"
        );
    }
}

/// Retention is load-bearing: the same linked seal drains linked once
/// retained, but an unretained (never-sealed) cell drains unlinked.
/// Omitting the retention flips a linked seal to an unlinked drain.
#[test]
fn unretained_linked_seal_drains_unlinked() {
    let programs = BTreeSet::from(["p11_entry_journal", "p11_return_journal"]);
    let attached = SealDrainScene::attest()
        .seal(&programs, || Ok(67))
        .expect("a valid subset seals");
    assert!(
        attached.journal_linked(),
        "the loaded journal pair seals linked"
    );
    assert!(
        !super::drain_linkage_from_sealed(None),
        "an unretained seal drains unlinked"
    );
    let mut cell = None;
    super::retain_sealed_linkage(&mut cell, &attached);
    assert!(
        super::drain_linkage_from_sealed(cell),
        "the retained seal drains linked"
    );
}

/// The drain derivation follows the sealed fact exactly: linked stays
/// linked, unlinked stays unlinked, and a never-sealed session drains
/// unlinked.
#[test]
fn drain_linkage_follows_the_sealed_fact() {
    assert!(
        super::drain_linkage_from_sealed(Some(true)),
        "a linked seal drains linked"
    );
    assert!(
        !super::drain_linkage_from_sealed(Some(false)),
        "an unlinked seal drains unlinked"
    );
    assert!(
        !super::drain_linkage_from_sealed(None),
        "a never-sealed session drains unlinked"
    );
}

/// Linked seal over the real journal object: when the build carries the
/// production journal bytes, the production core seals linked over its
/// parsed program inventory, and the retained fact drains linked.
/// Omitted-object builds assert the omission and skip.
#[test]
fn sealed_real_journal_object_drains_linked() {
    if env!("P11SCOPE_JOURNAL_ENABLED") != "1" {
        assert_eq!(env!("P11SCOPE_JOURNAL_OUTPUTS"), "");
        return;
    }
    let scene = SealDrainScene::attest();
    let journal =
        aya_obj::Object::parse(super::journal::journal_object()).expect("journal bytes parse");
    let programs: BTreeSet<&str> = journal.programs.keys().map(String::as_str).collect();
    let attached = scene
        .seal(&programs, || Ok(71))
        .expect("a valid subset seals");
    assert!(
        attached.journal_linked(),
        "the real journal inventory seals linked"
    );
    let mut cell = None;
    super::retain_sealed_linkage(&mut cell, &attached);
    assert!(
        super::drain_linkage_from_sealed(cell),
        "the real journal seal drains linked"
    );
}

/// The native production sealer delegates to the inventory core: it reads
/// the loaded program inventory and the attach-cell mint from native I/O
/// and seals through the one production core.
#[test]
fn native_seal_delegates_to_the_inventory_core() {
    let production = crate::test_support::split_sources::production("src/attach.rs");
    let start = production
        .find("pub(crate) fn seal_attached_subset_native(")
        .expect("production sealer present");
    let end = production[start..]
        .find("fn seal_attached_subset_from_programs(")
        .expect("production core follows the native sealer");
    let body = &production[start..start + end];
    assert!(
        body.contains("seal_attached_subset_from_programs("),
        "the native sealer must seal through the inventory core"
    );
    assert!(
        body.contains("ebpf.programs()"),
        "the native sealer reads the loaded inventory"
    );
    assert!(
        body.contains("mint_attach_generation()"),
        "the native sealer mints from the attach cell"
    );
    assert!(
        body.contains("&programs,"),
        "the native sealer must seal the live loaded inventory"
    );
}

/// The attested start retains its successful seal through the retention
/// seam, so the producers drain observes the sealed fact. Retention is a
/// single site on the sealed cell, placed after the seal's success: a
/// refused seal (`?`) never reaches it.
#[test]
fn attested_start_retains_through_the_seam() {
    let production = crate::test_support::split_sources::production("src/attach.rs");
    let start = production
        .find("pub(crate) fn start_attested(")
        .expect("attested start present");
    let end = production[start..]
        .find("fn semantic_descriptors(")
        .expect("descriptors read follows the attested start");
    let body = &production[start..start + end];
    assert!(
        body.contains(".proofs.sealed("),
        "the attested start must retain through the seam"
    );
    assert_eq!(
        body.matches(".proofs.sealed(").count(),
        1,
        "retention is a single site"
    );
    let sealed = body
        .find("seal_attached_subset_native(")
        .expect("the attested start seals");
    let retained = body
        .find(".proofs.sealed(")
        .expect("the attested start retains");
    assert!(sealed < retained, "retention follows the successful seal");
}

/// The production producers drain derives through the linkage seam from
/// the Session's retained sealed fact.
#[test]
fn production_drain_uses_the_linkage_seam() {
    let production = crate::test_support::split_sources::production("src/attach.rs");
    let start = production
        .find("pub(crate) fn drain_producers(")
        .expect("production drain present");
    let end = production[start..]
        .find("pub fn event_drain(")
        .expect("next drain follows the producers drain");
    let body = &production[start..start + end];
    assert!(
        body.contains("journal_linked: self.proofs.journal_linked()"),
        "the production drain must derive through the linkage seam"
    );
}

/// Behavioral drain linkage on a real Session (privileged): the
/// substring pins above cannot catch a dead-text copy whose live
/// wiring differs, so this cell seals over the actually loaded
/// program inventory with the native attach-cell mint and reads
/// the linkage back through the real `drain_producers`. A
/// never-sealed session drains unlinked; a session sealed over
/// the loaded journal pair drains linked with the same producer
/// identity; an ordinary session drains unlinked. Builds that
/// omit the journal object refuse the journal start with the
/// finite build reason instead. Runs in the installed linked
/// control cell (journal-on build, real Session).
#[ignore = "privileged: real Session seal-to-drain linkage (installed linked control)"]
#[test]
fn sealed_session_drain_linkage_is_behavioral() -> anyhow::Result<()> {
    use anyhow::Context as _;
    fn start_selected(
        cell: &CollectedSessionCell,
        journal: Option<&super::journal::JournalSpec>,
    ) -> anyhow::Result<super::Session> {
        let init = cell.provider_init_offset()?;
        let (pins, plan) = cell.pin_and_plan(&[init])?;
        super::Session::start_with_selected(
            &plan,
            &super::Scope::Pid(cell.child.id()),
            &pins,
            super::CapturePolicy::Allowlisted,
            None,
            None,
            None,
            super::BackendSelection::Multi,
            None,
            None,
            journal,
            false,
            false,
            super::require_multi_capable_host(),
            || crate::uretprobe_hazard::admit(None, false),
        )
    }

    fn seal_over_loaded_inventory(
        session: &super::Session,
        scene: SealDrainScene,
    ) -> std::result::Result<super::AttachedSemanticSet, SemanticRefusal> {
        let SealDrainScene {
            subset,
            pins,
            domain,
            retained,
            owned,
            _dir: _,
        } = scene;
        let programs: std::collections::BTreeSet<&str> =
            session.ebpf.programs().map(|(name, _)| name).collect();
        let maps = super::instance::InstanceMaps {
            ebpf: &session.ebpf,
        };
        super::seal_attached_subset_from_programs(
            subset,
            domain,
            super::CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &retained,
            &owned,
            |id| pins.retain_inventory_target(id).ok(),
            &programs,
            || maps.mint_attach_generation(),
        )
    }

    let cell = CollectedSessionCell::build()?;
    if env!("P11SCOPE_JOURNAL_ENABLED") == "1" {
        let mut session = start_selected(
            &cell,
            Some(&super::journal::JournalSpec { key_sizes: false }),
        )?;
        anyhow::ensure!(
            session.attach_failures().is_empty(),
            "attach failures: {:?}",
            session.attach_failures()
        );
        let unsealed = session
            .drain_producers()
            .context("the started session retains producers")?;
        anyhow::ensure!(
            !unsealed.journal_linked(),
            "a never-sealed session drains unlinked"
        );
        let attached = seal_over_loaded_inventory(&session, SealDrainScene::attest())
            .map_err(|reason| anyhow::anyhow!("journal seal refused: {reason}"))?;
        anyhow::ensure!(
            attached.journal_linked(),
            "the loaded journal pair seals linked"
        );
        // The one retention step `start_attested` performs, through
        // the same production seam, then the real drain readback.
        session.proofs.sealed(&attached);
        let sealed = session
            .drain_producers()
            .context("the sealed session retains producers")?;
        anyhow::ensure!(
            sealed.journal_linked(),
            "the sealed journal pair drains linked through the live wiring"
        );
        anyhow::ensure!(
            sealed.same_producers(&unsealed),
            "linkage is capability, not producer identity"
        );
        anyhow::ensure!(
            session.event_drain()?.consumption_cut().is_ok(),
            "the S1 EVENTS cursor stays live on the linked session"
        );
        session.detach_producers()?;
    } else {
        let refused = start_selected(
            &cell,
            Some(&super::journal::JournalSpec { key_sizes: false }),
        );
        let error = refused.err().context("omitted journal build refuses")?;
        anyhow::ensure!(
            format!("{error:#}").contains("journal-pair-unavailable-in-build"),
            "the omitted build refuses with its finite reason: {error:#}"
        );
    }
    // Ordinary arm in every build: a real ordinary session seals
    // and drains unlinked.
    let mut ordinary = start_selected(&cell, None)?;
    anyhow::ensure!(
        ordinary.attach_failures().is_empty(),
        "attach failures: {:?}",
        ordinary.attach_failures()
    );
    let attached = seal_over_loaded_inventory(&ordinary, SealDrainScene::attest())
        .map_err(|reason| anyhow::anyhow!("ordinary seal refused: {reason}"))?;
    anyhow::ensure!(
        !attached.journal_linked(),
        "the ordinary loaded inventory seals unlinked"
    );
    ordinary.proofs.sealed(&attached);
    let drained = ordinary
        .drain_producers()
        .context("the ordinary session retains producers")?;
    anyhow::ensure!(
        !drained.journal_linked(),
        "the ordinary session drains unlinked through the live wiring"
    );
    ordinary.detach_producers()?;
    Ok(())
}

/// The #[cfg(test)] sealer marks its attachment journal-linked, so
/// the Joint unit suites keep exercising the linked 0.6.0 world.
#[test]
fn test_seal_is_journal_linked() {
    let fixture = crate::semantics_objects::journal::tests::AttestationFixture::new(
        p11scope_ebpf_common::ImageIdentity {
            task_cookie: 71,
            exec_id: 0,
        },
    );
    assert!(
        fixture.attachment().journal_linked(),
        "the test sealer marks its attachment journal-linked"
    );
}

/// `reseal_test_attachment` rebuilds through the test sealer, so a
/// resealed attachment keeps the test seal's linkage.
#[test]
fn reseal_routes_through_the_test_sealer() {
    let production = crate::test_support::split_sources::production("src/attach.rs");
    let start = production
        .find("pub(crate) fn reseal_test_attachment(")
        .expect("test resealer present");
    let body = &production[start..];
    let end = body.find("\n}").expect("test resealer ends");
    assert!(
        body[..end].contains("seal_test_attachment"),
        "the test resealer rebuilds through the test sealer"
    );
}

/// The file check of a start, which comes before anything is loaded. A
/// deleted library has the bytes that were read, and programs go on using it:
/// it is no changed one. One with other bytes is.
#[test]
fn a_start_refuses_a_rewritten_provider_and_takes_a_deleted_one() {
    let start = |change: fn(&std::path::Path)| {
        let (subset, dir) = SealDrainScene::attest().into_subset();
        change(&dir.path().join("provider.so"));
        let started = super::Session::start_on_backend(
            subset.plan(),
            &super::Scope::Pid(std::process::id()),
            subset.pins(),
            CapturePolicy::Allowlisted,
            None,
            None,
            None,
            super::AttachBackend::Singles,
            None,
            None,
            None,
            false,
            false,
            &crate::uretprobe_hazard::ReturnProbeAdmission::for_test(),
        );
        // Without root a later stage refuses.
        started.err().map_or(String::new(), |error| format!("{error:#}"))
    };
    let refusal = format!("{}", super::PinnedProviderChanged);
    let rewritten = start(|path| std::fs::write(path, b"other bytes").unwrap());
    assert!(rewritten.contains(&refusal), "{rewritten}");
    let deleted = start(|path| std::fs::remove_file(path).unwrap());
    assert!(!deleted.contains(&refusal), "{deleted}");
}
