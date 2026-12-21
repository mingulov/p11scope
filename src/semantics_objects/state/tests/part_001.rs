
    /// No naive redemption in the completion primitive: origins mint
    /// only for calls with a staged completion (`apply_end`), while
    /// `complete` refuses already-staged calls — so a `redeem` call
    /// here could never trigger and would only retire a true marker.
    /// The sound Q2 caller needs the async-control sealing design
    /// (F2/U-3: `CallKind::Control`, census, staging, producer
    /// BEGIN/END); remove this pin when that design lands.
    #[test]
    fn complete_stages_without_redeeming() {
        let production =
            crate::test_support::split_sources::production("src/semantics_objects/state.rs");
        let complete = production
            .split_once("pub(super) fn complete(")
            .unwrap()
            .1
            .split_once("\n    }\n")
            .unwrap()
            .0;
        assert!(
            !complete.contains("redeem_deferred"),
            "complete stages only; redemption awaits the Q2 design: {complete}"
        );
    }

    #[test]
    fn model_memory_lens_moves_with_begun_and_created_calls() {
        use crate::kinds::function_id;
        use crate::semantics_objects::journal::StagingLedger;
        use crate::semantics_objects::{
            CallKey, CompleteInputPrefix, CompletedFact, HandleInput, MechanismEvidence,
            ObjectDomain, ObjectHandle, ObjectSemantics, OriginFact, RefCut, ResultSlot,
            SessionHandle, SlotScope,
        };
        use pkcs11_types::CkRv;
        let domain = ObjectDomain::reference(1, 1, 1, 1, 1);
        let mut model = ObjectSemantics::new();
        model.register_domain(domain).expect("domain registers");
        let zero = model.memory_lens();
        assert_eq!(zero.sessions.len, 0);
        assert_eq!(zero.objects.len, 0);
        assert_eq!(zero.pending.len, 0);
        assert_eq!(zero.pruned_sessions, 0);
        assert_eq!(zero.pruned_objects, 0);

        let mut ledger = StagingLedger::new();
        let session = SessionHandle::new(7).unwrap();
        let input = ObjectHandle::new(0xA11CE).unwrap();
        let scope = SlotScope::reference_known(3, 1);
        let origin = |cut: u64, key: u64, function: u32, inputs| OriginFact {
            domain,
            cut: RefCut::reference(cut),
            key: CallKey::reference(key),
            entry_ns: 100 + cut,
            function,
            session: HandleInput::Value(session),
            inputs,
            requested: [None, None],
            entry_mechanism: MechanismEvidence::Value(0x17),
            scope,
            entry_output: crate::semantics_objects::OutputEvidence::NonNull,
            thread: cut,
        };
        let create = function_id("C_CreateObject").unwrap();
        let token = model
            .begin(
                origin(1, 11, create, [HandleInput::Absent, HandleInput::Absent]),
                &mut ledger,
            )
            .expect("create begins");
        assert_eq!(model.memory_lens().pending.len, 1);
        model.complete(
            token,
            CompletedFact {
                cut: RefCut::reference(2),
                end_ns: 202,
                rv: CkRv::OK.0,
                return_mechanism: MechanismEvidence::Value(0x17),
                results: [ResultSlot::Handle(input), ResultSlot::NotCaptured],
                session_out: HandleInput::Value(session),
                found: crate::semantics_objects::FindResult::NotCaptured,
                attributes: None,
                thread: 2,
            },
            &mut ledger,
        );
        model.settle(
            CompleteInputPrefix::reference(
                domain,
                RefCut::reference(2),
                &[],
                Some(RefCut::reference(0)),
            ),
            &mut ledger,
        );
        let lens = model.memory_lens();
        assert_eq!(lens.pending.len, 0);
        assert_eq!(lens.objects.len, 1);
        assert_eq!(lens.sessions.len, 1);
        assert!(lens.objects.bytes > 0);
    }

    #[test]
    fn model_memory_lens_moves_with_deferred_and_pruned_maps() {
        use crate::semantics_objects::{
            HandleInput, ObjectDomain, ObjectHandle, ObjectSemantics, SessionHandle,
        };
        // Domains and their instance usage register together.
        let domain = ObjectDomain::reference(1, 1, 1, 1, 1);
        let mut model = ObjectSemantics::new();
        let before = model.memory_lens();
        assert_eq!(before.domains.len, 0);
        assert_eq!(before.instances.len, 0);
        model.register_domain(domain).expect("domain registers");
        let lens = model.memory_lens();
        assert_eq!(lens.domains.len, 1);
        assert_eq!(lens.instances.len, 1);
        assert!(lens.domains.bytes > 0);

        // Deferred mint lands in deferred_pending; GetID detach moves
        // the record to deferred_detached.
        let mut fx = DeferredFixture::new();
        let target = fx.target("C_SignInit");
        let zero = fx.state.memory_lens();
        assert_eq!(zero.deferred_pending.len, 0);
        assert_eq!(zero.deferred_detached.len, 0);
        let (token, effects) = fx.pending_access(
            HandleInput::Value(SessionHandle::new(DSESSION).unwrap()),
            HandleInput::Value(ObjectHandle::new(DKEY).unwrap()),
            target,
        );
        assert!(DeferredFixture::minted(&effects, token), "mint effect");
        assert_eq!(fx.state.memory_lens().deferred_pending.len, 1);
        fx.state
            .detach_deferred(fx.session, target, 42)
            .expect("detaches");
        let lens = fx.state.memory_lens();
        assert_eq!(lens.deferred_pending.len, 0);
        assert_eq!(lens.deferred_detached.len, 1);
        assert!(lens.deferred_detached.bytes > 0);

        // Releases, gaps and the pruned-domain memory through the
        // production writers on a policy-limits state.
        let mut state = ModelState::new(ObjectLimits::policy());
        let zero = state.memory_lens();
        assert_eq!(zero.deferred_releases.len, 0);
        assert_eq!(zero.recently_pruned.len, 0);
        assert_eq!(zero.gaps.len, 0);
        state.deferred_releases.push(7);
        state.gap(ObjectGap::BootstrapUnproven);
        let pruned = ObjectDomain::reference(9, 9, 9, 9, 9);
        state.recently_pruned.push_back(pruned);
        state.recently_pruned_set.insert(pruned);
        let lens = state.memory_lens();
        assert_eq!(lens.deferred_releases.len, 1);
        assert_eq!(lens.recently_pruned.len, 1);
        assert_eq!(lens.gaps.len, 1);
        assert!(lens.gaps.bytes > 0);
    }

    /// Minor 6 twin: a re-pruned domain must not sit in the deque twice
    /// while the set holds it once. The bypass insert simulates a
    /// domain that returned to `domains` while still in pruned memory
    /// (production `register_domain` refuses this; the guard keeps the
    /// deque/set lengths in sync regardless).
    #[test]
    fn prune_skips_duplicate_recently_pruned_domain() {
        let mut state = ModelState::new(ObjectLimits::policy());
        let domain = ObjectDomain::reference(7, 7, 7, 7, 7);
        state.recently_pruned.push_back(domain);
        state.recently_pruned_set.insert(domain);
        let ended = DomainState {
            ended: Some(ObjectGap::BootstrapUnproven),
            ..Default::default()
        };
        state.domains.insert(domain, ended);
        state.prune_domains();
        assert!(!state.domains.contains_key(&domain));
        assert_eq!(
            state
                .recently_pruned
                .iter()
                .filter(|d| **d == domain)
                .count(),
            1,
            "no duplicate deque entry"
        );
        assert_eq!(
            state.recently_pruned.len(),
            state.recently_pruned_set.len(),
            "deque and set stay in sync"
        );
    }

    fn scalar(value: u16) -> FieldState {
        FieldState::Value(FieldValue::Scalar(value))
    }

    fn established_with(pairs: &[(SafeAttributeKind, FieldState)]) -> ViewRecord {
        let mut established = [FieldState::Unknown; METADATA_FIELDS];
        for (kind, state) in pairs {
            established[field_index(*kind)] = *state;
        }
        ViewRecord {
            domain: ObjectDomain::reference(1, 1, 1, 1, 1),
            session: SessionIncarnation(7),
            handle: ObjectHandle::new(9).unwrap(),
            origin: ViewOrigin::FirstObserved,
            creator: None,
            birth: Birth::Unknown,
            lifetime: Lifetime::Live,
            attribution: Attribution::Valid,
            references: 0,
            key_uses: 0,
            key_retained: false,
            pair_mate: None,
            requested: [FieldState::Unknown; METADATA_FIELDS],
            established,
            established_source: [None; METADATA_FIELDS],
            queries: [QueryStatus::NotQueried; METADATA_FIELDS],
            creation_truncated: false,
            creation_seen: [false; METADATA_FIELDS],
            creation_template_seen: false,
            creation_partly_read: false,
            keypair_private: false,
            creation_expects_curve_params: false,
        }
    }

    // Healthy twins: an established compatible class keeps the combined
    // label, and an unknown class does not block it.
    #[test]
    fn combined_label_healthy_class_key_pairs() {
        use SafeAttributeKind::*;
        let aes = established_with(&[
            (Class, scalar(4)),
            (KeyType, scalar(0x1f)),
            (ValueLen, scalar(16)),
        ]);
        assert_eq!(aes.label(), Some(KeyLabel::Aes { value_len: 16 }));
        let rsa = established_with(&[
            (Class, scalar(3)),
            (KeyType, scalar(0x00)),
            (ModulusBits, scalar(2048)),
        ]);
        assert_eq!(rsa.label(), Some(KeyLabel::Rsa { modulus_bits: 2048 }));
        let rsa_public = established_with(&[
            (Class, scalar(2)),
            (KeyType, scalar(0x00)),
            (ModulusBits, scalar(4096)),
        ]);
        assert_eq!(
            rsa_public.label(),
            Some(KeyLabel::Rsa { modulus_bits: 4096 })
        );
        let ec = established_with(&[
            (Class, scalar(2)),
            (KeyType, scalar(0x03)),
            (
                EcParams,
                FieldState::Value(FieldValue::Curve(SafeCurve::Secp256r1)),
            ),
        ]);
        assert_eq!(
            ec.label(),
            Some(KeyLabel::Ec {
                curve: SafeCurve::Secp256r1
            })
        );
        let unknown_class = established_with(&[(KeyType, scalar(0x1f)), (ValueLen, scalar(32))]);
        assert_eq!(unknown_class.label(), Some(KeyLabel::Aes { value_len: 32 }));
    }

    // Failure twin: a conflicting class withholds the combined label.
    #[test]
    fn combined_label_withheld_on_class_conflict() {
        use SafeAttributeKind::*;
        let conflicted = established_with(&[
            (Class, FieldState::Conflict(Some(FieldValue::Scalar(4)))),
            (KeyType, scalar(0x1f)),
            (ValueLen, scalar(16)),
        ]);
        assert_eq!(conflicted.label(), None);
    }

    // Failure twins: an established class incompatible with the key
    // type withholds the combined label (AES needs secret_key; RSA/EC
    // need public_key/private_key).
    #[test]
    fn combined_label_withheld_on_incompatible_class() {
        use SafeAttributeKind::*;
        let curve = FieldState::Value(FieldValue::Curve(SafeCurve::Secp384r1));
        for (key_type, size_kind, size, class, name) in [
            (0x1f, ValueLen, 16, 2, "aes under public_key"),
            (0x1f, ValueLen, 24, 0, "aes under data"),
            (0x00, ModulusBits, 2048, 4, "rsa under secret_key"),
            (0x00, ModulusBits, 1024, 1, "rsa under certificate"),
            (0x00, ModulusBits, 3072, 0, "rsa under data"),
        ] {
            let view = established_with(&[
                (Class, scalar(class)),
                (KeyType, scalar(key_type)),
                (size_kind, scalar(size)),
            ]);
            assert_eq!(view.label(), None, "{name}");
        }
        for (class, name) in [
            (4, "ec under secret_key"),
            (1, "ec under certificate"),
            (0, "ec under data"),
        ] {
            let view = established_with(&[
                (Class, scalar(class)),
                (KeyType, scalar(0x03)),
                (EcParams, curve),
            ]);
            assert_eq!(view.label(), None, "{name}");
        }
    }

    // F16 (7.05 PQC) healthy twins: every valid family/code pair
    // labels under public_key, private_key, or an unknown class.
    #[test]
    fn combined_label_pqc_healthy_pairs() {
        use crate::semantics_objects::PqcCode;
        use SafeAttributeKind::*;
        for (key_type, set, code, name) in [
            (0x4a, 1, PqcCode::MlDsa44, "ml-dsa-44"),
            (0x4a, 2, PqcCode::MlDsa65, "ml-dsa-65"),
            (0x4a, 3, PqcCode::MlDsa87, "ml-dsa-87"),
            (0x49, 1, PqcCode::MlKem512, "ml-kem-512"),
            (0x49, 2, PqcCode::MlKem768, "ml-kem-768"),
            (0x49, 3, PqcCode::MlKem1024, "ml-kem-1024"),
            (0x4b, 1, PqcCode::SlhDsaSha2128s, "slh-dsa-sha2-128s"),
            (0x4b, 12, PqcCode::SlhDsaShake256f, "slh-dsa-shake-256f"),
        ] {
            for class in [None, Some(2), Some(3)] {
                let mut pairs = vec![(KeyType, scalar(key_type)), (ParameterSet, scalar(set))];
                if let Some(class) = class {
                    pairs.push((Class, scalar(class)));
                }
                let view = established_with(&pairs);
                assert_eq!(
                    view.label(),
                    Some(KeyLabel::Pqc(code)),
                    "{name} class {class:?}"
                );
            }
        }
        // The remaining ten SLH-DSA codes label under private_key.
        for (set, code) in [
            (2, PqcCode::SlhDsaShake128s),
            (3, PqcCode::SlhDsaSha2128f),
            (4, PqcCode::SlhDsaShake128f),
            (5, PqcCode::SlhDsaSha2192s),
            (6, PqcCode::SlhDsaShake192s),
            (7, PqcCode::SlhDsaSha2192f),
            (8, PqcCode::SlhDsaShake192f),
            (9, PqcCode::SlhDsaSha2256s),
            (10, PqcCode::SlhDsaShake256s),
            (11, PqcCode::SlhDsaSha2256f),
        ] {
            let view = established_with(&[
                (Class, scalar(3)),
                (KeyType, scalar(0x4b)),
                (ParameterSet, scalar(set)),
            ]);
            assert_eq!(view.label(), Some(KeyLabel::Pqc(code)), "slh-dsa set {set}");
        }
    }

    // F16 (7.05 PQC) failure twins: a missing side, an out-of-range
    // code for the family, a conflict, or an incompatible class
    // withholds the PQC label — "unknown parameter set", never a
    // guessed name.
    #[test]
    fn combined_label_pqc_withheld_without_type_and_set() {
        use SafeAttributeKind::*;
        // Type without set, set without type.
        let type_only = established_with(&[(KeyType, scalar(0x4a))]);
        assert_eq!(type_only.label(), None, "type alone never labels");
        let set_only = established_with(&[(ParameterSet, scalar(2))]);
        assert_eq!(set_only.label(), None, "set alone never labels");
        // Valid code for another family: ML-DSA/ML-KEM stop at 3.
        for (key_type, set, name) in [
            (0x4a, 0, "ml-dsa set 0"),
            (0x4a, 4, "ml-dsa set 4"),
            (0x4a, 12, "ml-dsa set 12"),
            (0x49, 0, "ml-kem set 0"),
            (0x49, 4, "ml-kem set 4"),
            (0x4b, 0, "slh-dsa set 0"),
            (0x4b, 13, "slh-dsa set 13"),
            (0x48, 2, "non-PQC type with a set code"),
        ] {
            let view = established_with(&[
                (Class, scalar(3)),
                (KeyType, scalar(key_type)),
                (ParameterSet, scalar(set)),
            ]);
            assert_eq!(view.label(), None, "{name}");
        }
        // Conflicts withhold.
        let conflicted_set = established_with(&[
            (Class, scalar(3)),
            (KeyType, scalar(0x4a)),
            (
                ParameterSet,
                FieldState::Conflict(Some(FieldValue::Scalar(2))),
            ),
        ]);
        assert_eq!(conflicted_set.label(), None, "conflicted set");
        let conflicted_type = established_with(&[
            (Class, scalar(3)),
            (
                KeyType,
                FieldState::Conflict(Some(FieldValue::Scalar(0x4a))),
            ),
            (ParameterSet, scalar(2)),
        ]);
        assert_eq!(conflicted_type.label(), None, "conflicted type");
        // PQC keys are public/private-key objects, like RSA/EC.
        for (class, name) in [(4, "secret_key"), (1, "certificate"), (0, "data")] {
            let view = established_with(&[
                (Class, scalar(class)),
                (KeyType, scalar(0x4a)),
                (ParameterSet, scalar(2)),
            ]);
            assert_eq!(view.label(), None, "ml-dsa under {name}");
        }
    }

    // ==================== 6.07b deferred-mint (userspace) ====================

    const DSESSION: u64 = 7;
    const DKEY: u64 = 9;

    struct DeferredFixture {
        state: ModelState,
        domain: ObjectDomain,
        session: SessionIncarnation,
        object: ObjectId,
        next_key: u64,
        next_token: u64,
    }

    impl DeferredFixture {
        fn new() -> Self {
            let mut state = ModelState::new(ObjectLimits::policy());
            let domain = ObjectDomain::reference(1, 1, 1, 1, 1);
            state.register_domain(domain).expect("domain registers");
            state.domains.get_mut(&domain).expect("domain").bootstrap = Some(0);
            let session = state
                .alloc_session(
                    domain,
                    SessionHandle::new(DSESSION).unwrap(),
                    SessionOrigin::Opened,
                    SlotScope::reference_known(0, 0),
                )
                .expect("session opens");
            let object = state
                .alloc_view(
                    domain,
                    session,
                    ObjectHandle::new(DKEY).unwrap(),
                    ViewOrigin::FirstObserved,
                    Birth::Unknown,
                    [FieldState::Unknown; METADATA_FIELDS],
                    Lifetime::Live,
                )
                .expect("view binds");
            // Establish an AES-128 label with valid attribution, plus
            // one requested field, so the frozen triple is nontrivial.
            let view = state.objects.get_mut(&object).expect("view");
            view.established[field_index(SafeAttributeKind::Class)] = scalar(4);
            view.established[field_index(SafeAttributeKind::KeyType)] = scalar(0x1f);
            view.established[field_index(SafeAttributeKind::ValueLen)] = scalar(16);
            view.requested[field_index(SafeAttributeKind::ValueLen)] = scalar(16);
            Self {
                state,
                domain,
                session,
                object,
                next_key: 100,
                next_token: 100,
            }
        }

        fn target(&mut self, name: &str) -> u32 {
            crate::kinds::function_id(name).expect("catalog function")
        }

        /// Drive one PENDING Access END through begin+end replay.
        fn pending_access(
            &mut self,
            session: HandleInput<SessionHandle>,
            input0: HandleInput<ObjectHandle>,
            function: u32,
        ) -> (CallToken, ObjectEffects) {
            let mut ledger = super::super::journal::StagingLedger::new();
            self.pending_access_with_ledger(session, input0, function, &mut ledger)
        }

        /// Drive one PENDING Access END through begin+end replay
        /// against a caller-held ledger, so deferred charges
        /// accumulate in it across mints.
        fn pending_access_with_ledger(
            &mut self,
            session: HandleInput<SessionHandle>,
            input0: HandleInput<ObjectHandle>,
            function: u32,
            ledger: &mut super::super::journal::StagingLedger,
        ) -> (CallToken, ObjectEffects) {
            self.next_key += 1;
            self.next_token += 1;
            let token = CallToken(self.next_token);
            let call = PendingCall {
                domain: self.domain,
                key: CallKey::reference(self.next_key),
                begin: 10,
                begin_thread: 10,
                entry_ns: 100,
                function,
                kind: CallKind::Object(ObjectAction::Access),
                session,
                inputs: [input0, HandleInput::Absent],
                requested: [None, None],
                derive_protocol: DeriveResultProtocol::Unavailable,
                entry_mechanism: MechClass::Value,
                entry_output: OutputEvidence::NotCaptured,
                scope: SlotScope::Unknown,
                completion: Some(Completion {
                    cut: 11,
                    end_thread: 11,
                    end_ns: 110,
                    rv: CkRv::PENDING.0,
                    return_mechanism: MechanismEvidence::NotCaptured,
                    results: [ResultSlot::NotCaptured, ResultSlot::NotCaptured],
                    session_out: HandleInput::Absent,
                    found: FindResult::NotCaptured,
                    attributes: None,
                    malformed: false,
                }),
                fenced: false,
                begin_applied: false,
                end_applied: false,
                snapshot: EMPTY_SNAPSHOT,
            };
            self.state.pending.insert(token, call);
            self.state.apply_begin(token);
            let mut effects = ObjectEffects::default();
            self.state.apply_end(token, &mut effects, ledger);
            (token, effects)
        }

        /// Drive one C_CloseSession OK END through begin+end replay
        /// against a caller-held ledger, so session disposal runs on
        /// the production end path with ledger access.
        fn close_session_with_ledger(
            &mut self,
            session: HandleInput<SessionHandle>,
            ledger: &mut super::super::journal::StagingLedger,
        ) {
            self.next_key += 1;
            self.next_token += 1;
            let token = CallToken(self.next_token);
            let call = PendingCall {
                domain: self.domain,
                key: CallKey::reference(self.next_key),
                begin: 10,
                begin_thread: 10,
                entry_ns: 100,
                function: crate::kinds::function_id("C_CloseSession").expect("catalog function"),
                kind: CallKind::Lifecycle(lifecycle::CLOSE_SESSION),
                session,
                inputs: [HandleInput::Absent, HandleInput::Absent],
                requested: [None, None],
                derive_protocol: DeriveResultProtocol::Unavailable,
                entry_mechanism: MechClass::Value,
                entry_output: OutputEvidence::NotCaptured,
                scope: SlotScope::Unknown,
                completion: Some(Completion {
                    cut: 11,
                    end_thread: 11,
                    end_ns: 110,
                    rv: CkRv::OK.0,
                    return_mechanism: MechanismEvidence::NotCaptured,
                    results: [ResultSlot::NotCaptured, ResultSlot::NotCaptured],
                    session_out: HandleInput::Absent,
                    found: FindResult::NotCaptured,
                    attributes: None,
                    malformed: false,
                }),
                fenced: false,
                begin_applied: false,
                end_applied: false,
                snapshot: EMPTY_SNAPSHOT,
            };
            self.state.pending.insert(token, call);
            self.state.apply_begin(token);
            let mut effects = ObjectEffects::default();
            self.state.apply_end(token, &mut effects, ledger);
        }

        /// Drive one C_SessionCancel END through begin+end replay
        /// against a caller-held ledger, so cancel disposal runs on
        /// the production end path with ledger access.
        fn session_cancel_with_ledger(
            &mut self,
            session: HandleInput<SessionHandle>,
            rv: u64,
            ledger: &mut super::super::journal::StagingLedger,
        ) {
            self.next_key += 1;
            self.next_token += 1;
            let token = CallToken(self.next_token);
            let call = PendingCall {
                domain: self.domain,
                key: CallKey::reference(self.next_key),
                begin: 10,
                begin_thread: 10,
                entry_ns: 100,
                function: crate::kinds::function_id("C_SessionCancel").expect("catalog function"),
                kind: CallKind::Lifecycle(lifecycle::SESSION_CANCEL),
                session,
                inputs: [HandleInput::Absent, HandleInput::Absent],
                requested: [None, None],
                derive_protocol: DeriveResultProtocol::Unavailable,
                entry_mechanism: MechClass::Value,
                entry_output: OutputEvidence::NotCaptured,
                scope: SlotScope::Unknown,
                completion: Some(Completion {
                    cut: 11,
                    end_thread: 11,
                    end_ns: 110,
                    rv,
                    return_mechanism: MechanismEvidence::NotCaptured,
                    results: [ResultSlot::NotCaptured, ResultSlot::NotCaptured],
                    session_out: HandleInput::Absent,
                    found: FindResult::NotCaptured,
                    attributes: None,
                    malformed: false,
                }),
                fenced: false,
                begin_applied: false,
                end_applied: false,
                snapshot: EMPTY_SNAPSHOT,
            };
            self.state.pending.insert(token, call);
            self.state.apply_begin(token);
            let mut effects = ObjectEffects::default();
            self.state.apply_end(token, &mut effects, ledger);
        }

        fn minted(effects: &ObjectEffects, token: CallToken) -> bool {
            effects
                .effects
                .contains(&ObjectEffect::DeferredMinted { call: token })
        }

        /// Current holder of one live detached record, by origin
        /// ticket: key-shape independent.
        fn detached_holder(&self, ticket: CallToken) -> Option<SessionIncarnation> {
            self.state
                .deferred_detached
                .values()
                .find(|detached| detached.origin.ticket == ticket)
                .expect("detached record live")
                .holder
        }
    }

    /// The known scope value behind a reference scope, for detached
    /// key literals.
    fn known_scope(slot: u64, token_epoch: u64) -> KnownScope {
        match SlotScope::reference_known(slot, token_epoch) {
            SlotScope::Known(known) => known,
            SlotScope::Unknown => unreachable!("reference scope is known"),
        }
    }

    // F1–F4: a qualified PENDING END with a settled input freezes the
    // origin ticket, position, function, domain, generation, session
    // and the reference-grade metadata/label/attribution triple.
    #[test]
    fn deferred_mint_freezes_qualified_inputs() {
        let mut fx = DeferredFixture::new();
        let target = fx.target("C_SignInit");
        let before = fx.state.objects.len();
        let (token, effects) = fx.pending_access(
            HandleInput::Value(SessionHandle::new(DSESSION).unwrap()),
            HandleInput::Value(ObjectHandle::new(DKEY).unwrap()),
            target,
        );
        assert!(DeferredFixture::minted(&effects, token), "mint effect");
        let record = fx
            .state
            .deferred_pending
            .get(&(fx.session, target))
            .expect("record stored under (origin session, target)");
        assert_eq!(record.ticket, token);
        assert_eq!(record.position, fx.state.pending[&token].key.admission());
        assert_eq!(record.function, target);
        assert_eq!(record.domain, fx.domain);
        assert_eq!(record.generation, fx.state.domains[&fx.domain].generation);
        assert_eq!(record.session, Some(fx.session));
        let view = fx.state.objects[&fx.object].clone();
        match record.inputs[0] {
            DeferredInput::Frozen {
                object,
                key_use,
                metadata,
                label,
                key_type,
                attribution_valid,
                first_observed,
                lost,
            } => {
                assert_eq!(
                    first_observed,
                    matches!(view.origin, ViewOrigin::FirstObserved)
                );
                assert_eq!(object, fx.object);
                assert!(key_use, "access input is a key use");
                assert_eq!(metadata, ModelState::metadata_flags_of(&view));
                assert_eq!(label, view.label());
                assert_eq!(label, Some(super::KeyLabel::Aes { value_len: 16 }));
                assert_eq!(key_type, Some(0x1f), "the key type freezes with the label");
                assert!(attribution_valid);
                assert!(!lost);
            }
            other => panic!("input 0 freezes, got {other:?}"),
        }
        assert_eq!(record.inputs[1], DeferredInput::Absent);
        assert_eq!(fx.state.objects.len(), before, "mint allocates nothing");
        assert_eq!(fx.state.usage().deferred_origins, 1);
    }

    // F6: the deferred mint NEVER first-observes: a Deferred (unbound
    // at cut) input freezes Unproven, and no view is allocated.
    #[test]
    fn deferred_mint_never_first_observes() {
        let mut fx = DeferredFixture::new();
        let target = fx.target("C_SignInit");
        let before = fx.state.objects.len();
        let (token, effects) = fx.pending_access(
            HandleInput::Value(SessionHandle::new(DSESSION).unwrap()),
            HandleInput::Value(ObjectHandle::new(0xBEEF).unwrap()),
            target,
        );
        assert!(DeferredFixture::minted(&effects, token), "mint effect");
        let record = fx
            .state
            .deferred_pending
            .get(&(fx.session, target))
            .expect("record stored");
        assert_eq!(
            record.inputs[0],
            DeferredInput::Unproven(ObjectGap::PendingResultUnavailable)
        );
        assert_eq!(fx.state.objects.len(), before, "no first-observed view");
    }
