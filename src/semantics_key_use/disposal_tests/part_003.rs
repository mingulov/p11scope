
    /// One-unit polls never read past their grant: every 1-unit poll
    /// over a cursor-driven feed (retire + admission heads only;
    /// Bounded heads need a 56-unit reserve by design) debits exactly
    /// what it reads, refused leaves resume with state and custody
    /// intact, and the disposal completes with nothing lost.
    #[test]
    fn feed_disposal_one_unit_polls_never_read_past_grant() {
        use pkcs11_types::CkRv;
        let tag = "gate-one-unit";
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        ledger.prepare_capacity().unwrap();
        let mut fallback = StagingLedger::with_resources(pool.reserver());
        fallback.prepare_capacity().unwrap();
        let mut feed = joint_feed();
        let instance =
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(33);
        let heads = [
            call("C_OpenSession", 7, CkRv::OK.0, 100),
            pending_call(7, 110),
            SemanticCall {
                function: "C_Login".into(),
                session: 7,
                user_type: 1,
                rv: CkRv::OK.0,
                ts_ns: 120,
                ..SemanticCall::default()
            },
            call("C_CloseSession", 7, CkRv::OK.0, 130),
        ];
        for (index, head) in heads.iter().enumerate() {
            let head_origin = EffectOrigin {
                function: head.function.clone(),
                session: head.session,
                ts_ns: head.ts_ns,
            };
            feed.stage(head.clone(), head_origin, (index + 1) as u64, &mut ledger)
                .unwrap();
        }
        let mut cursor = FeedDisposalCursor::new(instance, true);
        let mut keyuse = KeyUseReducer::new();
        drive_disposal_checked(
            &mut cursor,
            &mut feed,
            &mut ledger,
            &mut fallback,
            &mut keyuse,
            1,
            tag,
        );
        assert_eq!(feed.staged_len(), 0, "{tag}");
        assert_eq!(feed.history_disposed(), 4, "{tag}");
        assert_eq!(
            unknown_sums(&keyuse),
            [0, 0, 0, 0],
            "{tag}: retires without machines emit no terminals"
        );
        assert_eq!(ledger.staged(), 0, "{tag}: every H9 released");
        assert_eq!(fallback.census(), 0, "{tag}: nothing minted");
    }
