
/// Pause thread-birth dating trusts the attach clock: every provider
/// attach body must stamp it before its first link mutation, holding the
/// window in a named binding to the end of the body, and the loader and
/// diagnostic probes (no provider hooks) must not. Deleting a stamp, or
/// dropping its window at once (`let _ =`), would date births against an
/// instant before the attach, the unsafe direction.
#[test]
fn hook_attach_stamps_cover_every_provider_attach_and_skip_the_loader_and_diagnostic_probes() {
    fn body<'a>(source: &'a str, signature: &str) -> &'a str {
        source
            .split_once(signature)
            .unwrap()
            .1
            .split_once("\n    }")
            .unwrap()
            .0
    }
    const STAMP: &str = "crate::discovery::pause::hook_attach_window";
    const BINDING: &str = "let _attach_window =";
    const PROVIDER_ATTACHES: [(&str, &str); 3] = [
        (
            "    pub(crate) fn attach_targets(",
            "self.book.collecting()",
        ),
        (
            "    pub(crate) fn attach_dynamic_export(",
            "attach_dynamic_export_with(",
        ),
        (
            "    pub(super) fn rebuild_affected_groups(",
            "multi_prog_fd(",
        ),
    ];
    const UNHOOKED: [&str; 2] = [
        "    pub(crate) fn attach_dynamic_loader(",
        "    pub(crate) fn attach_diagnostic_probe(",
    ];
    fn contract(source: &str) -> bool {
        PROVIDER_ATTACHES.iter().all(|(signature, mutation)| {
            let text = body(source, signature);
            let (Some(binding), Some(stamp)) = (text.find(BINDING), text.find(STAMP)) else {
                return false;
            };
            text.matches(STAMP).count() == 1
                && text.matches(BINDING).count() == 1
                && binding < stamp
                && !text[binding..stamp].contains(';')
                && text.find(mutation).is_some_and(|at| stamp < at)
        }) && UNHOOKED
            .iter()
            .all(|signature| !body(source, signature).contains(STAMP))
    }
    let source = crate::test_support::split_sources::read("src/attach.rs");
    assert!(contract(source));
    for (signature, _) in PROVIDER_ATTACHES {
        let start = source.find(signature).unwrap();
        let tail = source[start..].replacen(STAMP, "crate::discovery::pause::unstamped", 1);
        assert!(
            !contract(&format!("{}{}", &source[..start], tail)),
            "removed the stamp from {signature}"
        );
        let dropped = source[start..].replacen(BINDING, "let _ =", 1);
        assert!(
            !contract(&format!("{}{}", &source[..start], dropped)),
            "dropped the window at once in {signature}"
        );
    }
    for signature in UNHOOKED {
        let start = source.find(signature).unwrap();
        let opened = source[start..].find('{').unwrap() + start + 1;
        let stamped = format!(
            "{}\n        let _window = {STAMP}();{}",
            &source[..opened],
            &source[opened..]
        );
        assert!(!contract(&stamped), "stamped {signature}");
    }
}

/// The doctor self-probe must not need CAP_SYS_ADMIN where the host
/// proves uprobe-multi: a multi session links it, and the perf single
/// stays only as the fallback for a host that proves link_create but
/// refuses a pid-filtered link.
#[test]
fn diagnostic_probe_prefers_a_multi_link_on_multi_sessions() {
    fn body<'a>(source: &'a str, signature: &str) -> &'a str {
        source
            .split_once(signature)
            .unwrap()
            .1
            .split_once("\n    }")
            .unwrap()
            .0
    }
    let source = crate::test_support::split_sources::read("src/attach.rs");
    let text = body(source, "    pub(crate) fn attach_diagnostic_probe(");
    assert!(
        text.contains("AttachBackend::Multi"),
        "no multi branch in diagnostic attach"
    );
    assert!(
        text.contains("attach_group"),
        "diagnostic attach never links"
    );
    assert!(
        text.contains("UProbeScope::CallingProcess"),
        "perf fallback lost"
    );
}

#[test]
fn admission_refusals_precede_the_actual_session_factory_for_every_backend() {
    use super::{BackendSelection, CapturePolicy, Scope, Session};
    use crate::uretprobe_hazard::Action;
    let plan = crate::plan::build_from_reconciled_modules(&[]);
    let objects = crate::discovery::identity::PinnedObjects::empty();
    for backend in [
        BackendSelection::Auto,
        BackendSelection::Multi,
        BackendSelection::Singles,
    ] {
        for refusal in [
            Action::Refuse("unsafe kernel".into()),
            Action::NotPermitted("denied".into()),
            Action::FlavorMismatch("stale".into()),
        ] {
            let expected = match &refusal {
                Action::Refuse(_) => "unsafe kernel",
                Action::NotPermitted(_) => "denied",
                _ => "stale",
            };
            let error = Session::start_with_selected(
                &plan,
                &Scope::System,
                &objects,
                CapturePolicy::Allowlisted,
                None,
                None,
                None,
                backend,
                None,
                None,
                None,
                false,
                false,
                Ok(super::multi_host::MultiCapableHost::for_test()),
                || Err(refusal),
                None,
            )
            .err()
            .expect("refusal precedes backend selection and any BPF preparation");
            assert!(format!("{error:#}").contains(expected));
        }
    }
}

#[test]
fn empty_live_session_requires_host_admission_for_every_backend() {
    use super::{
        BackendSelection, CapturePolicy, MultiHostRefusal, MultiHostStage, Scope, Session,
    };
    let objects = crate::discovery::identity::PinnedObjects::empty();
    let plan = crate::plan::build_from_sources(&[], &[], &objects);
    assert!(plan.slots.is_empty());
    for selection in [
        BackendSelection::Auto,
        BackendSelection::Multi,
        BackendSelection::Singles,
    ] {
        for errno in [libc::EOPNOTSUPP, libc::EPERM, libc::EINVAL] {
            let refusal = MultiHostRefusal::for_test(MultiHostStage::SelfLink, Some(errno));
            let error = Session::start_with_selected(
                &plan,
                &Scope::System,
                &objects,
                CapturePolicy::Allowlisted,
                None,
                None,
                None,
                selection,
                None,
                None,
                None,
                false,
                false,
                Err(refusal),
                || panic!("host refusal must precede the return-probe assessment"),
                None,
            )
            .err()
            .expect("even an empty live plan requires a Multi-capable host");
            assert_eq!(
                error.downcast_ref::<MultiHostRefusal>(),
                Some(&refusal),
                "{error:#}"
            );
        }
    }
}

/// A real STOP_GATE mapping, with a second mapping standing in only for
/// native atomic updates. No Q receipt is constructed by the fixture.
struct FinishQGate {
    gate: super::StopGate,
    writer: std::ptr::NonNull<std::sync::atomic::AtomicU64>,
    len: usize,
    _file: std::fs::File,
}

impl FinishQGate {
    fn new() -> Self {
        use std::os::fd::{AsFd, AsRawFd};

        let file = tempfile::tempfile().unwrap();
        let len = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap();
        file.set_len(u64::try_from(len).unwrap()).unwrap();
        let gate = super::StopGate::from_map_fd(file.as_fd()).unwrap();
        let mapping = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        assert_ne!(mapping, libc::MAP_FAILED);
        Self {
            gate,
            writer: std::ptr::NonNull::new(mapping.cast()).unwrap(),
            len,
            _file: file,
        }
    }

    fn native_word(&self, value: u64) {
        // Both mappings refer to the same aligned AtomicU64 cell.
        unsafe { self.writer.as_ref() }.store(value, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Drop for FinishQGate {
    fn drop(&mut self) {
        unsafe { libc::munmap(self.writer.as_ptr().cast(), self.len) };
    }
}

/// Reuse the Session's actual observer with the fanout scene's ORIGINAL
/// EVENTS drain. This owner retains its DISCOVERY drain and real mmap
/// STOP_GATE for the whole fixture; neither ring positions nor Q can be
/// supplied by a caller. It never polls, scrubs, or creates another EVENTS
/// cursor, and an observed Q leaves the DISCOVERY record undelivered.
pub(crate) struct CollectedFinishQObserverForTest {
    gate: FinishQGate,
    producers: super::SessionDrainProducers,
    discovery_domain: crate::events::DiscoveryDomain,
    discovery: crate::events::DiscoveryDrain<crate::events::ScriptedRecords>,
    detach: super::OwnedProducerDetach,
}

impl CollectedFinishQObserverForTest {
    pub(crate) fn new(producers: &super::SessionDrainProducers) -> Self {
        Self::with_discovery_bytes(producers, [vec![0]])
    }

    /// Choose the original fixture records before the retained drain is
    /// created. This does not change Q observation or accept positions.
    pub(crate) fn with_discovery_bytes(
        producers: &super::SessionDrainProducers,
        records: impl IntoIterator<Item = Vec<u8>>,
    ) -> Self {
        let records: Vec<_> = records.into_iter().collect();
        let bound = records.len();
        let discovery_domain = crate::events::DiscoveryDomain::test_standin(0xf1d5);
        Self {
            gate: FinishQGate::new(),
            producers: producers.clone(),
            discovery: crate::events::DiscoveryDrain::over_domain(
                crate::events::ScriptedRecords::records(records, bound),
                discovery_domain.clone(),
            ),
            discovery_domain,
            detach: super::OwnedProducerDetach::NotStarted,
        }
    }

    pub(crate) fn request_stop(&self) {
        self.gate.gate.request_stop();
    }

    /// The collected-deferral entry condition over the live gate word.
    pub(crate) fn collected_defer_entry_open(&self) -> bool {
        self.gate.gate.stop_requested() && self.gate.gate.quiescent()
    }

    /// Set the gate word directly. Production STOP never clears and
    /// never admits a body after quiescence; the states this reaches
    /// exist only to prove the deferral entry reads live state.
    pub(crate) fn set_gate_word_for_test(&self, word: u64) {
        self.gate.native_word(word);
    }

    pub(crate) fn discovery_domain(&self) -> &crate::events::DiscoveryDomain {
        &self.discovery_domain
    }

    pub(crate) fn discovery_remaining(&self) -> usize {
        self.discovery.source().remaining()
    }

    pub(crate) fn discovery_drain(
        &self,
    ) -> &crate::events::DiscoveryDrain<crate::events::ScriptedRecords> {
        &self.discovery
    }

    pub(super) fn retained_owner(&self) -> super::CollectedFinishQOwner<'_> {
        super::CollectedFinishQOwner {
            gate: &self.gate.gate,
            producers: &self.producers,
            discovery: &self.discovery_domain,
            detach: &self.detach,
        }
    }

    /// Borrow the SAME original drain used by the private Q observer.
    pub(crate) fn discovery_drain_mut(
        &mut self,
    ) -> &mut crate::events::DiscoveryDrain<crate::events::ScriptedRecords> {
        &mut self.discovery
    }

    pub(crate) fn observe(
        &self,
        expected: &super::SessionDrainProducers,
        grant: Option<&crate::semantics_objects::journal::SessionDrainGrant>,
        events: &crate::events::EventDrain<crate::events::ScriptedRecords>,
    ) -> anyhow::Result<Option<super::CollectedFinishQ>> {
        super::observe_collected_finish_q_with(
            super::CollectedFinishQOwner {
                gate: &self.gate.gate,
                producers: &self.producers,
                discovery: &self.discovery_domain,
                detach: &self.detach,
            },
            expected,
            grant,
            || {
                events
                    .consumption_cut()
                    .map_err(|reason| anyhow::anyhow!("original EVENTS cut refused: {reason:?}"))
            },
            || Ok(crate::events::discovery_drain_positions(&self.discovery)),
        )
    }
}

#[derive(Clone, Copy)]
enum FinishQReadControl {
    Normal,
    EventsError,
    DiscoveryError,
    LoseQuiescence,
}

struct FinishQFixture {
    gate: FinishQGate,
    producers: super::SessionDrainProducers,
    discovery_domain: crate::events::DiscoveryDomain,
    detach: super::OwnedProducerDetach,
    events: crate::events::EventDrain<crate::events::ScriptedRecords>,
    discovery: crate::events::DiscoveryDrain<crate::events::ScriptedRecords>,
    reads: std::cell::Cell<(usize, usize)>,
}

impl FinishQFixture {
    fn new(native: NativeDomainId) -> Self {
        use crate::events::{
            DiscoveryDomain, DiscoveryDrain, EventDrain, EventsDomain, ScriptedRecords,
        };

        let events = EventsDomain::test_standin(0xf1a1);
        let discovery_domain = DiscoveryDomain::test_standin(0xf1d1);
        Self {
            gate: FinishQGate::new(),
            producers: super::SessionDrainProducers::test_pair(native, events.clone()),
            discovery_domain: discovery_domain.clone(),
            detach: super::OwnedProducerDetach::NotStarted,
            events: EventDrain::over_domain(
                ScriptedRecords::records([vec![0], vec![0]], 4),
                events,
            ),
            discovery: DiscoveryDrain::over_domain(
                ScriptedRecords::records([vec![0]], 1),
                discovery_domain,
            ),
            reads: std::cell::Cell::new((0, 0)),
        }
    }

    fn observe(
        &self,
        expected: &super::SessionDrainProducers,
        grant: Option<&crate::semantics_objects::journal::SessionDrainGrant>,
        control: FinishQReadControl,
    ) -> anyhow::Result<Option<super::CollectedFinishQ>> {
        let owner = super::CollectedFinishQOwner {
            gate: &self.gate.gate,
            producers: &self.producers,
            discovery: &self.discovery_domain,
            detach: &self.detach,
        };
        // This is the SAME private observer builder that Session must
        // supply with its own fields. Only native ring reads are leaves.
        super::observe_collected_finish_q_with(
            owner,
            expected,
            grant,
            || {
                let (events, discovery) = self.reads.get();
                self.reads.set((events + 1, discovery));
                if matches!(control, FinishQReadControl::EventsError) {
                    anyhow::bail!("injected EVENTS position failure");
                }
                self.events
                    .consumption_cut()
                    .map_err(|reason| anyhow::anyhow!("EVENTS cut refused: {reason:?}"))
            },
            || {
                let (events, discovery) = self.reads.get();
                self.reads.set((events, discovery + 1));
                if matches!(control, FinishQReadControl::DiscoveryError) {
                    anyhow::bail!("injected DISCOVERY position failure");
                }
                if matches!(control, FinishQReadControl::LoseQuiescence) {
                    self.gate
                        .native_word(p11scope_ebpf_common::STOP_GATE_STOP | 1);
                }
                Ok(crate::events::discovery_drain_positions(&self.discovery))
            },
        )
    }
}

/// Removing either STOP or the count-zero condition would mint authority
/// before the actual native producer gate has reached Q.
#[test]
fn collected_finish_q_requires_actual_stopped_quiescence() {
    let _session_port: fn(
        &mut super::Session,
        &super::SessionDrainProducers,
        Option<&crate::semantics_objects::journal::SessionDrainGrant>,
    ) -> anyhow::Result<Option<super::CollectedFinishQ>> =
        super::Session::observe_collected_finish_q;
    let fixture = FinishQFixture::new(NativeDomainId::mint());
    for word in [0, 3, p11scope_ebpf_common::STOP_GATE_STOP | 3] {
        fixture.gate.native_word(word);
        assert!(
            fixture
                .observe(&fixture.producers, None, FinishQReadControl::Normal)
                .unwrap()
                .is_none()
        );
        assert_eq!(fixture.reads.get(), (0, 0));
    }
    fixture.gate.native_word(0);
    fixture.gate.gate.request_stop();
    let q = fixture
        .observe(&fixture.producers, None, FinishQReadControl::Normal)
        .unwrap()
        .unwrap();
    assert!(q.matches_owner(&fixture.producers, &fixture.discovery_domain));
    assert_eq!((q.events_stop(), q.discovery_stop()), (16, 8));
    assert_eq!(fixture.events.source().remaining(), 2);
    assert_eq!(fixture.discovery.source().remaining(), 1);
}

/// Numeric map IDs alone cannot splice another retained allocation;
/// optional drain metadata must neither be ignored nor upgraded from None.
#[test]
fn collected_finish_q_binds_producers_grant_and_detach_owner() {
    use crate::events::{DiscoveryDomain, EventsDomain};
    use crate::semantics_objects::journal::{SessionDrainGrant, tests::AttestationFixture};

    let mut admission = AttestationFixture::new(p11scope_ebpf_common::ImageIdentity {
        task_cookie: 71,
        exec_id: 0,
    });
    let mut fixture = FinishQFixture::new(admission.domain());
    fixture.gate.gate.request_stop();
    let input = admission.admit_function("C_CreateObject");
    let grant = SessionDrainGrant::observe(&fixture.producers, &input).unwrap();
    let foreign_events = super::SessionDrainProducers::test_pair(
        admission.domain(),
        EventsDomain::test_standin(0xf1a2),
    );
    let foreign_grant = SessionDrainGrant::observe(&foreign_events, &input).unwrap();
    let equal_id_allocation = super::SessionDrainProducers::test_pair(
        admission.domain(),
        EventsDomain::test_standin(0xf1a1),
    );
    let foreign_native = super::SessionDrainProducers::test_pair(
        NativeDomainId::mint(),
        fixture.producers.events.clone(),
    );
    assert!(grant.matches_producers(&fixture.producers));
    assert!(!grant.matches_producers(&foreign_events));
    assert!(!grant.matches_producers(&foreign_native));
    for expected in [&foreign_events, &equal_id_allocation, &foreign_native] {
        assert!(
            fixture
                .observe(expected, Some(&grant), FinishQReadControl::Normal)
                .is_err()
        );
    }
    assert!(
        fixture
            .observe(
                &fixture.producers,
                Some(&foreign_grant),
                FinishQReadControl::Normal
            )
            .is_err()
    );
    assert_eq!(fixture.reads.get(), (0, 0));
    let q = fixture
        .observe(&fixture.producers, Some(&grant), FinishQReadControl::Normal)
        .unwrap()
        .unwrap();
    assert!(q.matches_retained_grant(&grant));
    assert!(!q.matches_owner(&equal_id_allocation, &fixture.discovery_domain));
    assert!(!q.matches_owner(&fixture.producers, &DiscoveryDomain::test_standin(0xf1d1)));
    let negative_only = fixture
        .observe(&fixture.producers, None, FinishQReadControl::Normal)
        .unwrap()
        .unwrap();
    assert!(!negative_only.matches_retained_grant(&grant));
    for detach in [
        super::OwnedProducerDetach::Unproved,
        super::OwnedProducerDetach::Complete,
        super::OwnedProducerDetach::Pending {
            worker: super::CleanupWorker::pre_start_with_spawn(
                Box::new(|_, _| Ok(())),
                std::sync::Arc::new(|| std::time::Duration::ZERO),
                |_| Err(std::io::Error::other("fixture starts no cleanup thread")),
            ),
            started: std::time::Instant::now(),
            had_work: false,
            progress: cleanup_worker::DetachPollPrinter::new(),
        },
    ] {
        fixture.detach = detach;
        let before = fixture.reads.get();
        assert!(
            fixture
                .observe(&fixture.producers, Some(&grant), FinishQReadControl::Normal)
                .is_err()
        );
        assert_eq!(fixture.reads.get(), before);
    }
}

/// A single early gate read or swallowed position error must not mint Q.
#[test]
fn collected_finish_q_rechecks_quiescence_and_preserves_read_errors() {
    for control in [
        FinishQReadControl::EventsError,
        FinishQReadControl::DiscoveryError,
        FinishQReadControl::LoseQuiescence,
    ] {
        let fixture = FinishQFixture::new(NativeDomainId::mint());
        fixture.gate.gate.request_stop();
        let result = fixture.observe(&fixture.producers, None, control);
        if matches!(control, FinishQReadControl::LoseQuiescence) {
            assert!(result.unwrap().is_none());
            assert_eq!(fixture.reads.get(), (1, 1));
        } else {
            assert!(result.is_err());
        }
        assert_eq!(fixture.events.source().remaining(), 2);
        assert_eq!(fixture.discovery.source().remaining(), 1);
    }
}

/// Q is an upper bound, not an assertion that this original drained or
/// was clean. Another cursor and a post-Q write cannot fit that bound.
#[test]
fn collected_finish_q_bounds_original_cut_without_claiming_drain() {
    use crate::events::{EventDrain, ScriptedRecords};
    use std::ops::ControlFlow;

    let mut fixture = FinishQFixture::new(NativeDomainId::mint());
    let original = fixture.events.consumption_cut().unwrap();
    assert!(!original.is_drained());
    fixture.events.source_mut().push_record(vec![0]);
    fixture.gate.gate.request_stop();
    let q = fixture
        .observe(&fixture.producers, None, FinishQReadControl::Normal)
        .unwrap()
        .unwrap();
    assert_eq!(q.events_stop(), 24);
    assert!(q.covers_events_bounds(&original));
    assert!(!q.events_at_bound(&original));
    let other_cursor = EventDrain::over_domain(
        ScriptedRecords::records([], 0),
        fixture.producers.events.clone(),
    );
    assert!(!q.covers_events_bounds(&other_cursor.consumption_cut().unwrap()));
    fixture.events.poll(Some(1), |_| ControlFlow::Continue(()));
    let prefix = fixture.events.consumption_cut().unwrap();
    assert!(q.covers_events_bounds(&prefix));
    assert!(!q.events_at_bound(&prefix));
    assert_eq!(
        fixture.events.malformed(),
        1,
        "bounds do not erase observed loss"
    );
    fixture.events.poll(Some(2), |_| ControlFlow::Continue(()));
    let end = fixture.events.consumption_cut().unwrap();
    assert!(q.covers_events_bounds(&end));
    assert!(q.events_at_bound(&end));
    fixture.events.source_mut().push_record(vec![0]);
    assert!(!q.covers_events_bounds(&fixture.events.consumption_cut().unwrap()));
}

#[test]
fn object_transport_ordinary_policy_requires_verified_rows() {
    use super::{CapturePolicy, object_transport_rows_with};
    use std::sync::Arc;

    for command in ["profile", "trace"] {
        let policy = CapturePolicy::from_cli(command, false, false).unwrap();
        let rows = Arc::new(publish_object_descriptors());
        let mut reads = 0;
        let selected = object_transport_rows_with(policy, None, || {
            reads += 1;
            Ok(Arc::clone(&rows))
        })
        .unwrap()
        .unwrap();
        assert_eq!(reads, 1);
        assert!(Arc::ptr_eq(&selected, &rows));
        let refused = object_transport_rows_with(policy, None, || {
            anyhow::bail!("injected frozen-map readback failure")
        });
        assert!(
            refused.is_err(),
            "{command} must not silently fall back to 368-byte records"
        );
    }
}

#[test]
fn object_transport_attested_rows_are_shared_without_new_authority() {
    use super::{CapturePolicy, object_transport_rows_with};
    use std::sync::Arc;

    let rows = Arc::new(publish_object_descriptors());
    let selected = object_transport_rows_with(CapturePolicy::Allowlisted, Some(&rows), || {
        panic!("attested transport reuses its verified rows")
    })
    .unwrap()
    .unwrap();
    assert!(Arc::ptr_eq(&selected, &rows));
    for policy in [
        CapturePolicy::AggregateOnly,
        CapturePolicy::UnsafeUnvalidatedMetadata,
    ] {
        assert!(
            object_transport_rows_with(policy, Some(&rows), || {
                panic!("non-object policy must not acquire transport rows")
            })
            .unwrap()
            .is_none()
        );
    }
}

struct FakeObjectMap {
    rows: BTreeMap<u32, ObjectDescriptorWire>,
    order: Vec<u32>,
    frozen: bool,
    frozen_at_readback: Vec<bool>,
    fail_set: Option<u32>,
    fail_readbacks: usize,
    fail_freeze: bool,
}

impl FakeObjectMap {
    fn new() -> Self {
        Self {
            rows: BTreeMap::new(),
            order: Vec::new(),
            frozen: false,
            frozen_at_readback: Vec::new(),
            fail_set: None,
            fail_readbacks: 0,
            fail_freeze: false,
        }
    }

    fn set(map: &mut Self, index: u32, row: ObjectDescriptorWire) -> anyhow::Result<()> {
        if map.frozen {
            anyhow::bail!("frozen map rejects writes");
        }
        if Some(index) == map.fail_set {
            anyhow::bail!("injected set failure");
        }
        map.order.push(index);
        map.rows.insert(index, row);
        Ok(())
    }

    fn readback(map: &mut Self) -> anyhow::Result<Vec<ObjectDescriptorWire>> {
        if map.fail_readbacks > 0 {
            map.fail_readbacks -= 1;
            anyhow::bail!("injected readback failure");
        }
        map.frozen_at_readback.push(map.frozen);
        (0..105)
            .map(|index| {
                map.rows
                    .get(&index)
                    .copied()
                    .ok_or_else(|| anyhow::anyhow!("missing row {index}"))
            })
            .collect()
    }

    fn freeze(map: &mut Self) -> anyhow::Result<()> {
        if map.fail_freeze {
            anyhow::bail!("injected freeze failure");
        }
        map.frozen = true;
        Ok(())
    }
}

#[test]
fn object_producer_publication_reads_freezes_and_rechecks_same_state() {
    let domain = NativeDomainId::mint();
    let proof = publish_and_freeze_object_descriptors_with(
        FakeObjectMap::new(),
        domain,
        FakeObjectMap::set,
        FakeObjectMap::readback,
        FakeObjectMap::freeze,
    )
    .unwrap();
    assert_eq!(proof.rows, publish_object_descriptors());
    assert_eq!(proof.domain, domain);
    assert_eq!(proof.state.order, (0..105).collect::<Vec<_>>());
    assert_eq!(proof.state.frozen_at_readback, vec![false, true]);
    assert!(proof.state.frozen);
}

#[test]
fn object_custody_publication_encodes_canonical_rows() {
    use super::object_descriptor_row_bytes;
    use p11scope_ebpf_common::object_wire::{
        OBJECT_ACTION_DESTROY, OBJECT_GUARD_NAMED, verify_object_descriptors,
    };
    let rows = publish_object_descriptors();
    assert!(verify_object_descriptors(&rows));
    assert_eq!(rows.len(), 105);
    for (index, row) in rows.iter().enumerate() {
        let bytes = object_descriptor_row_bytes(row);
        assert_eq!(
            u32::from_le_bytes(bytes[0..4].try_into().unwrap()),
            row.function,
            "row {index} function"
        );
        assert_eq!(&bytes[4..6], &row.input_args, "row {index} inputs");
        assert_eq!(&bytes[6..8], &row.result_args, "row {index} results");
        assert_eq!(&bytes[8..12], &row.template_args, "row {index} template");
        assert_eq!(bytes[12], row.find_capacity_arg, "row {index} capacity");
        assert_eq!(bytes[13], row.find_count_arg, "row {index} count");
        assert_eq!(bytes[14], row.action, "row {index} action");
        assert_eq!(bytes[15], row.guard, "row {index} guard");
    }
    assert_eq!(rows[0], none_object_wire());
    assert_eq!(object_descriptor_row_bytes(&rows[0])[14..], [0, 0]);
    assert_eq!(rows[23].function, 22);
    assert_eq!(rows[23].action, OBJECT_ACTION_DESTROY);
    assert_eq!(rows[23].guard, OBJECT_GUARD_NAMED);
}

#[test]
fn object_producer_publication_stops_at_each_io_failure() {
    for fail_at in [0, 57, 104] {
        let mut map = FakeObjectMap::new();
        map.fail_set = Some(fail_at);
        let result = publish_and_freeze_object_descriptors_with(
            map,
            NativeDomainId::mint(),
            FakeObjectMap::set,
            FakeObjectMap::readback,
            FakeObjectMap::freeze,
        );
        assert!(
            matches!(result, Err(SemanticRefusal::Descriptor)),
            "set failure at {fail_at} refuses"
        );
    }
    let mut map = FakeObjectMap::new();
    map.fail_readbacks = 1;
    let result = publish_and_freeze_object_descriptors_with(
        map,
        NativeDomainId::mint(),
        FakeObjectMap::set,
        FakeObjectMap::readback,
        FakeObjectMap::freeze,
    );
    assert!(matches!(result, Err(SemanticRefusal::Descriptor)));
    let mut calls = 0;
    let result = publish_and_freeze_object_descriptors_with(
        FakeObjectMap::new(),
        NativeDomainId::mint(),
        FakeObjectMap::set,
        |map: &mut FakeObjectMap| {
            calls += 1;
            if calls == 2 {
                return Err(anyhow::anyhow!("second readback fails"));
            }
            FakeObjectMap::readback(map)
        },
        FakeObjectMap::freeze,
    );
    assert!(matches!(result, Err(SemanticRefusal::Descriptor)));
    let mut map = FakeObjectMap::new();
    map.fail_freeze = true;
    let result = publish_and_freeze_object_descriptors_with(
        map,
        NativeDomainId::mint(),
        FakeObjectMap::set,
        FakeObjectMap::readback,
        FakeObjectMap::freeze,
    );
    assert!(matches!(result, Err(SemanticRefusal::Descriptor)));
}

#[test]
fn object_producer_publication_refuses_every_inexact_table() {
    fn published() -> FakeObjectMap {
        let mut map = FakeObjectMap::new();
        for (index, row) in publish_object_descriptors().iter().copied().enumerate() {
            FakeObjectMap::set(&mut map, index as u32, row).unwrap();
        }
        map
    }
    let canonical = publish_object_descriptors().to_vec();
    let mut swapped = canonical.clone();
    swapped.swap(21, 22);
    let mut altered_eligible = canonical.clone();
    altered_eligible[21].action = OBJECT_ACTION_COPY;
    let mut altered_none = canonical.clone();
    altered_none[5].action = OBJECT_ACTION_ACCESS;
    let short = canonical[..104].to_vec();
    let mut long = canonical.clone();
    long.push(none_object_wire());
    let cases: Vec<(&str, Vec<ObjectDescriptorWire>)> = vec![
        ("swapped", swapped),
        ("altered eligible", altered_eligible),
        ("altered NONE", altered_none),
        ("short", short),
        ("long", long),
        ("blank", vec![none_object_wire(); 105]),
        ("empty", Vec::new()),
    ];
    for (label, table) in cases {
        let result = publish_and_freeze_object_descriptors_with(
            published(),
            NativeDomainId::mint(),
            FakeObjectMap::set,
            |_: &mut FakeObjectMap| Ok(table.clone()),
            FakeObjectMap::freeze,
        );
        assert!(
            matches!(result, Err(SemanticRefusal::Descriptor)),
            "{label} readback refuses"
        );
    }
    // A corrupting write path refuses against an honest readback.
    let result = publish_and_freeze_object_descriptors_with(
        FakeObjectMap::new(),
        NativeDomainId::mint(),
        |map: &mut FakeObjectMap, index, mut row| {
            if index == 21 {
                row.action = OBJECT_ACTION_COPY;
            }
            FakeObjectMap::set(map, index, row)
        },
        FakeObjectMap::readback,
        FakeObjectMap::freeze,
    );
    assert!(matches!(result, Err(SemanticRefusal::Descriptor)));
}
