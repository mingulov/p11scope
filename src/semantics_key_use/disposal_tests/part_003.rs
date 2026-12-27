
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

    /// Calls without a proof are cleaned up in the order of their returns. One
    /// that began before the library was started again ends nothing of the new
    /// run there either.
    #[test]
    fn feed_disposal_keeps_late_calls_out_of_the_new_run() {
        use pkcs11_types::CkRv;
        let none = p11scope_ebpf_common::SESSION_NONE;
        let lasted = |begin: u64, call: SemanticCall| SemanticCall {
            duration_ns: call.ts_ns - begin,
            ..call
        };
        let init = |begin, end| lasted(begin, call("C_Initialize", none, 0, end));
        let fin = |begin, end| lasted(begin, call("C_Finalize", none, 0, end));
        let signs = |session, at| {
            [
                call("C_OpenSession", session, 0, at),
                init_call("C_SignInit", session, 0x40, at + 1),
            ]
        };
        let invalid = CkRv::SESSION_HANDLE_INVALID.0;
        let late_part = || lasted(30, call("C_SignFinal", 1, invalid, 64));
        let own_part = || call("C_SignFinal", 1, 0, 90);
        let courses = [
            (
                "after the end",
                [
                    vec![init(1, 2)],
                    signs(1, 10).into(),
                    vec![fin(40, 50), init(52, 54)],
                    signs(1, 60).into(),
                    vec![late_part(), own_part()],
                ]
                .concat(),
                // The old signature was cancelled when its library ended.
                [1, 0, 1, 0],
            ),
            (
                "before the late end",
                [
                    vec![init(1, 2)],
                    signs(1, 10).into(),
                    signs(2, 12).into(),
                    vec![init(52, 54)],
                    signs(1, 60).into(),
                    vec![late_part(), fin(40, 80), own_part()],
                ]
                .concat(),
                // The first one lost its session to the new one, the second one
                // was cancelled by the late end.
                [1, 0, 1, 1],
            ),
        ];
        let instance =
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(34);
        for (tag, heads, expected) in courses {
            let pool = SemanticResourcePool::default();
            let mut ledger = StagingLedger::with_resources(pool.reserver());
            ledger.prepare_capacity().unwrap();
            let mut fallback = StagingLedger::with_resources(pool.reserver());
            fallback.prepare_capacity().unwrap();
            let mut feed = joint_feed();
            for (index, head) in heads.into_iter().enumerate() {
                let head_origin = origin(&head.function, head.session, head.ts_ns);
                feed.stage(head, head_origin, (index + 1) as u64, &mut ledger)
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
                64,
                tag,
            );
            assert_eq!(unknown_sums(&keyuse), expected, "{tag}");
        }
    }
