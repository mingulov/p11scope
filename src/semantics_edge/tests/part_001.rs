
    const AES_GCM: u64 = 0x1087;
    const RSA_PSS: u64 = 0x000d;

    fn call(function: &str, session: u64, rv: u64, ts_ns: u64) -> SemanticCall {
        SemanticCall {
            function: function.into(),
            rv,
            session,
            ts_ns,
            ..SemanticCall::default()
        }
    }

    fn init(function: &str, session: u64, mechanism: u64, ts_ns: u64) -> SemanticCall {
        SemanticCall {
            function: function.into(),
            session,
            mechanism,
            capture: capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL,
            ts_ns,
            ..SemanticCall::default()
        }
    }

    fn op(function: &str, session: u64, ts_ns: u64) -> SemanticCall {
        SemanticCall {
            function: function.into(),
            session,
            capture: capture::MECHANISM_NONE | capture::OUTPUT_NON_NULL,
            ts_ns,
            ..SemanticCall::default()
        }
    }

    #[test]
    fn edge_memory_lens_moves_with_observed_sessions() {
        let mut edge = EdgeSemantics::default();
        let zero = edge.memory_lens();
        assert_eq!(zero.open.len, 0);
        assert_eq!(zero.active.len, 0);
        assert_eq!(zero.mechs.len, 0);
        assert_eq!(zero.pending.len, 0);
        assert_eq!(zero.detached.len, 0);
        edge.observe(&call("C_OpenSession", 7, 0, 100));
        edge.observe(&init("C_SignInit", 7, RSA_PSS, 200));
        // One PENDING op minted through GetID lands in detached.
        let sign_id = crate::kinds::function_id("C_Sign").unwrap();
        let mut pending = op("C_Sign", 7, 210);
        pending.rv = CkRv::PENDING.0;
        edge.observe(&pending);
        let mut get_id = call("C_AsyncGetID", 7, CkRv::OK.0, 220);
        get_id.target_function = sign_id;
        get_id.async_value = 42;
        edge.observe(&get_id);
        let lens = edge.memory_lens();
        assert_eq!(lens.open.len, 1);
        assert_eq!(lens.active.len, 1);
        assert_eq!(lens.mechs.len, 1);
        assert_eq!(lens.detached.len, 1);
        assert!(lens.open.bytes > 0);
    }

    #[test]
    fn init_success_starts_an_initialized_operation() {
        let mut edge = EdgeSemantics::default();
        assert_eq!(edge.observe(&init("C_SignInit", 7, RSA_PSS, 100)), 0);
        assert_eq!(edge.label(), SEMANTIC_OBSERVED);
        assert!(edge.has_live_operations());
        assert_eq!(
            edge.active_summary(),
            vec![("sign".to_string(), OpState::Initialized, 1)]
        );
        assert_eq!(edge.calls(), 1);
        assert_eq!(edge.started(), 1);
        let stat = &edge.mechanisms()[&RSA_PSS];
        assert_eq!(stat.calls, 1);
        assert_eq!(stat.errors, 0);
        assert!(stat.ops.contains("sign"));
        assert_eq!(stat.last_seen_ns, 100);
        assert!(stat.functions.contains("C_SignInit"));
        assert!(stat.returns.contains(&CkRv::OK.0));
        assert!(!stat.truncated);
    }

    #[test]
    fn init_with_flagged_unregistered_mechanism_tracks_row_under_raw_id() {
        // Round 2: the Detailed return path publishes unregistered ids
        // with `capture::MECHANISM_UNREGISTERED` set alongside
        // `MECHANISM_VALUE`. The mask-gated reducer admits them exactly
        // like registered ids (row keyed by the raw id plus the started
        // machine); naming stays a render-layer lookup.
        let mut edge = EdgeSemantics::default();
        let mut flagged = init("C_SignInit", 7, 0xCE53_43A9, 100);
        flagged.capture |= capture::MECHANISM_UNREGISTERED;
        assert_eq!(edge.observe(&flagged), 0);
        assert_eq!(edge.label(), SEMANTIC_OBSERVED);
        assert_eq!((edge.calls(), edge.started()), (1, 1));
        let stat = &edge.mechanisms()[&0xCE53_43A9];
        assert_eq!((stat.calls, stat.errors), (1, 0));
        assert_eq!(stat.last_seen_ns, 100);
        assert!(stat.functions.contains("C_SignInit"));
    }

    #[test]
    fn failed_init_creates_no_operation_and_no_mechanism() {
        let mut edge = EdgeSemantics::default();
        let failed = SemanticCall {
            rv: CkRv::OPERATION_ACTIVE.0,
            ..init("C_SignInit", 7, RSA_PSS, 100)
        };
        edge.observe(&failed);
        assert_eq!(edge.calls(), 1);
        assert_eq!(edge.started(), 0);
        assert!(edge.mechanisms().is_empty());
        assert!(!edge.has_live_operations());
        assert_eq!(edge.label(), SEMANTIC_UNKNOWN_NO_EVIDENCE);
    }

    #[test]
    fn retry_loop_is_n_calls_one_operation() {
        let mut edge = EdgeSemantics::default();
        edge.observe(&init("C_EncryptInit", 7, AES_GCM, 100));
        let mut retry = op("C_EncryptUpdate", 7, 110);
        retry.rv = CkRv::BUFFER_TOO_SMALL.0;
        edge.observe(&retry);
        edge.observe(&op("C_EncryptUpdate", 7, 120));
        edge.observe(&op("C_EncryptFinal", 7, 130));
        assert_eq!(edge.calls(), 4);
        assert_eq!(edge.started(), 1);
        assert_eq!(edge.completed(), 1);
        assert_eq!(edge.cancelled(), 0);
        assert_eq!(edge.failed(), 0);
        assert!(!edge.has_live_operations());
        assert_eq!(edge.mechanisms()[&AES_GCM].calls, 4);
        assert_eq!(edge.mechanisms()[&AES_GCM].errors, 1);
        assert_eq!(edge.mechanisms()[&AES_GCM].last_seen_ns, 130);
    }

    #[test]
    fn size_query_retains_then_retry_completes() {
        let mut edge = EdgeSemantics::default();
        edge.observe(&init("C_SignInit", 7, RSA_PSS, 100));
        let mut query = op("C_Sign", 7, 110);
        query.rv = CkRv::BUFFER_TOO_SMALL.0;
        edge.observe(&query);
        assert!(edge.has_live_operations());
        assert_eq!(
            edge.active_summary(),
            vec![("sign".to_string(), OpState::InProgress, 1)]
        );
        edge.observe(&op("C_Sign", 7, 120));
        assert_eq!((edge.calls(), edge.started(), edge.completed()), (3, 1, 1));
        assert!(!edge.has_live_operations());
    }

    #[test]
    fn init_with_unreadable_mechanism_tracks_an_unknown_mechanism_operation() {
        // F5: a trusted OK Init with an unreadable mechanism still
        // establishes one operation (category + initialized state);
        // its Update/completion advance it with no invented mechanism.
        let mut edge = EdgeSemantics::default();
        let mut unreadable = init("C_SignInit", 7, 0, 100);
        unreadable.capture = capture::MECHANISM_UNREADABLE | capture::OUTPUT_NON_NULL;
        edge.observe(&unreadable);
        assert_eq!(edge.started(), 1);
        assert!(edge.has_live_operations());
        assert!(edge.mechanisms().is_empty(), "no invented mechanism ID");
        assert_eq!(edge.label(), SEMANTIC_OBSERVED);
        edge.observe(&op("C_SignUpdate", 7, 110));
        assert_eq!(
            edge.active_summary(),
            vec![("sign".to_string(), OpState::InProgress, 1)]
        );
        edge.observe(&op("C_SignFinal", 7, 120));
        assert_eq!((edge.started(), edge.completed()), (1, 1));
        assert!(edge.mechanisms().is_empty());
        assert_eq!(edge.orphans(), 0);
    }

    #[test]
    fn null_mechanism_init_cancels_only_for_null_cancel_descriptors() {
        // `C_SignInit` declares null-cancel: NULL stays a genuine
        // cancel (no machine), exactly as before.
        let mut edge = EdgeSemantics::default();
        edge.observe(&init("C_SignInit", 7, RSA_PSS, 100));
        let mut null = init("C_SignInit", 7, 0, 110);
        null.capture = capture::MECHANISM_NULL | capture::OUTPUT_NON_NULL;
        edge.observe(&null);
        assert_eq!(edge.started(), 1);
        assert_eq!(edge.cancelled(), 1);
        assert!(!edge.has_live_operations());
        // `C_MessageSignInit` does not: NULL tracks unknown and counts
        // the capture failure.
        let mut edge = EdgeSemantics::default();
        let mut null = init("C_MessageSignInit", 7, 0, 100);
        null.capture = capture::MECHANISM_NULL | capture::OUTPUT_NON_NULL;
        edge.observe(&null);
        assert_eq!(edge.started(), 1);
        assert!(edge.has_live_operations());
        assert!(edge.mechanisms().is_empty());
        assert_eq!(edge.evidence().semantic_capture_failures, 1);
    }

    #[test]
    fn cross_session_update_never_joins() {
        let mut edge = EdgeSemantics::default();
        edge.observe(&init("C_SignInit", 7, RSA_PSS, 100));
        edge.observe(&op("C_SignUpdate", 8, 110));
        assert_eq!(edge.orphans(), 1);
        assert_eq!(edge.started(), 1);
        assert_eq!(
            edge.active_summary(),
            vec![("sign".to_string(), OpState::Initialized, 1)]
        );
    }

    #[test]
    fn update_without_init_invents_nothing() {
        let mut edge = EdgeSemantics::default();
        edge.observe(&op("C_SignUpdate", 7, 100));
        assert_eq!(edge.orphans(), 1);
        assert_eq!(edge.started(), 0);
        assert!(edge.mechanisms().is_empty());
        assert_eq!(edge.label(), SEMANTIC_UNKNOWN_NO_EVIDENCE);
    }

    #[test]
    fn competing_init_cancels_the_replaced_operation() {
        let mut edge = EdgeSemantics::default();
        edge.observe(&init("C_SignInit", 7, RSA_PSS, 100));
        edge.observe(&init("C_SignInit", 7, AES_GCM, 110));
        assert_eq!(edge.started(), 2);
        assert_eq!(edge.cancelled(), 1);
        assert_eq!(edge.completed(), 0);
        assert!(edge.has_live_operations());
        assert!(edge.mechanisms().contains_key(&RSA_PSS));
        assert!(edge.mechanisms().contains_key(&AES_GCM));
    }

    #[test]
    fn cancel_close_and_finalize_end_as_cancelled_never_completed() {
        let mut edge = EdgeSemantics::default();
        edge.observe(&init("C_SignInit", 7, RSA_PSS, 100));
        edge.observe(&init("C_EncryptInit", 8, AES_GCM, 110));
        let mut cancel = call("C_SessionCancel", 7, CkRv::OK.0, 120);
        cancel.flags = 0x0000_0800; // CKF_SIGN
        edge.observe(&cancel);
        assert_eq!(edge.cancelled(), 1);
        assert!(edge.has_live_operations());
        edge.observe(&call("C_CloseSession", 8, CkRv::OK.0, 130));
        assert_eq!(edge.cancelled(), 2);
        assert_eq!(edge.evidence().unmatched_closes, 1);
        assert!(!edge.has_live_operations());
        edge.observe(&init("C_DigestInit", 9, 0x250, 140));
        edge.observe(&call("C_Finalize", SESSION_NONE, CkRv::OK.0, 150));
        assert_eq!(edge.cancelled(), 3);
        assert_eq!(edge.completed(), 0);
    }

    #[test]
    fn close_all_without_observed_open_ends_machines_unknown() {
        // F4: an Init observed after mid-life attach creates a machine
        // with no proven slot; a successful CloseAllSessions then ends
        // it unknown (slot uncertainty) — never left definitely live,
        // never a proven cancel.
        let mut edge = EdgeSemantics::default();
        edge.observe(&init("C_SignInit", 7, RSA_PSS, 100));
        assert!(edge.has_live_operations());
        edge.observe(&call("C_CloseAllSessions", SESSION_NONE, CkRv::OK.0, 110));
        assert!(!edge.has_live_operations());
        assert_eq!(edge.unknown(), 1);
        assert_eq!(edge.cancelled(), 0);
        assert_eq!(edge.completed(), 0);
        // A session proven on ANOTHER slot is proven unaffected and
        // stays live through this slot's close-all.
        let mut edge = EdgeSemantics::default();
        let mut open = call("C_OpenSession", 8, CkRv::OK.0, 90);
        open.slot_id = 1;
        edge.observe(&open);
        edge.observe(&init("C_SignInit", 8, RSA_PSS, 100));
        edge.observe(&call("C_CloseAllSessions", SESSION_NONE, CkRv::OK.0, 110));
        assert!(edge.has_live_operations());
        assert_eq!(edge.unknown(), 0);
    }

    #[test]
    fn failed_cancel_with_two_flags_clears_and_counts_ambiguity() {
        let mut edge = EdgeSemantics::default();
        edge.observe(&init("C_SignInit", 7, RSA_PSS, 100));
        let mut cancel = call("C_SessionCancel", 7, CkRv::OPERATION_CANCEL_FAILED.0, 110);
        cancel.flags = 0x0000_0800 | 0x0000_0400; // CKF_SIGN | CKF_DIGEST
        edge.observe(&cancel);
        assert_eq!(edge.cancelled(), 1);
        assert_eq!(edge.evidence().session_cancel_ambiguities, 1);
        let mut unknown = call("C_SessionCancel", 7, CkRv::OK.0, 120);
        unknown.flags = 0x8000_0000_0000_0000;
        edge.observe(&unknown);
        assert_eq!(edge.evidence().session_cancel_unknown_flags, 1);
    }

    #[test]
    fn loss_invalidation_ends_unknown_and_keeps_history() {
        let mut edge = EdgeSemantics::default();
        edge.observe(&init("C_SignInit", 7, RSA_PSS, 100));
        edge.observe(&op("C_SignUpdate", 7, 110));
        edge.invalidate();
        assert_eq!(edge.unknown(), 1);
        assert_eq!(edge.completed(), 0);
        assert!(!edge.has_live_operations());
        // Historical claims stand; only "right now" was invalidated.
        assert_eq!(edge.label(), SEMANTIC_OBSERVED);
        assert_eq!(edge.mechanisms()[&RSA_PSS].calls, 2);
    }

    #[test]
    fn pending_init_across_loss_cannot_recreate_definite_state() {
        // F3: a pending Init queued before a loss boundary must not
        // establish an operation when its completion lands after it.
        let mut edge = EdgeSemantics::default();
        let mut pending = init("C_SignInit", 7, RSA_PSS, 100);
        pending.rv = CkRv::PENDING.0;
        edge.observe(&pending);
        edge.invalidate();
        let mut complete = call("C_AsyncComplete", 7, CkRv::OK.0, 110);
        complete.target_function = crate::kinds::function_id("C_SignInit").unwrap();
        edge.observe(&complete);
        assert_eq!(edge.started(), 0, "no operation from pre-loss custody");
        assert_eq!(edge.orphans(), 1);
        assert!(!edge.has_live_operations());
        assert!(edge.mechanisms().is_empty());
    }

    #[test]
    fn detached_completion_across_loss_orphans() {
        // F3: a detached pending Init (GetID issued, completion still
        // outstanding) is custody too: loss kills it, the late
        // completion orphans instead of establishing an operation.
        let mut edge = EdgeSemantics::default();
        edge.observe(&call("C_OpenSession", 7, CkRv::OK.0, 90));
        let mut pending = init("C_SignInit", 7, RSA_PSS, 100);
        pending.rv = CkRv::PENDING.0;
        edge.observe(&pending);
        let init_id = crate::kinds::function_id("C_SignInit").unwrap();
        let mut get_id = call("C_AsyncGetID", 7, CkRv::OK.0, 110);
        get_id.target_function = init_id;
        get_id.async_value = 7;
        edge.observe(&get_id);
        edge.invalidate();
        let mut complete = call("C_AsyncComplete", 7, CkRv::OK.0, 120);
        complete.target_function = init_id;
        edge.observe(&complete);
        assert_eq!(edge.started(), 0, "no operation from pre-loss custody");
        assert_eq!(edge.orphans(), 1);
        assert!(!edge.has_live_operations());
    }

    #[test]
    fn pending_eviction_ends_the_live_owning_machine_unknown() {
        // F3/C2: evicting a pending call whose owning machine is still
        // live ends that machine unknown (its outstanding history is
        // lost) — `async_evictions` alone is not the accounting.
        let mut edge = EdgeSemantics::default();
        edge.observe(&init("C_SignInit", 1, RSA_PSS, 100));
        let mut first = op("C_Sign", 1, 110);
        first.rv = CkRv::PENDING.0;
        edge.observe(&first);
        for session in 2..=(MAX_EDGE_PENDING as u64 + 1) {
            let mut extra = op("C_Sign", session, 110);
            extra.rv = CkRv::PENDING.0;
            edge.observe(&extra);
        }
        assert_eq!(edge.evidence().async_evictions, 1);
        assert_eq!(edge.unknown(), 1, "the owning machine ends unknown");
        assert_eq!(edge.completed(), 0);
        assert!(!edge.has_live_operations());
        // The evicted call's late completion is unattributable now.
        let mut complete = call("C_AsyncComplete", 1, CkRv::OK.0, 200);
        complete.target_function = crate::kinds::function_id("C_Sign").unwrap();
        edge.observe(&complete);
        assert_eq!(edge.orphans(), 1);
        assert_eq!(edge.completed(), 0);
    }

    #[test]
    fn downgrades_render_unknown_with_cause_precedence() {
        let mut edge = EdgeSemantics::default();
        let mut unauthorized = init("C_SignInit", 7, RSA_PSS, 100);
        unauthorized.authorized = false;
        edge.observe(&unauthorized);
        assert_eq!(edge.calls(), 0);
        assert_eq!(edge.label(), SEMANTIC_UNKNOWN_UNAUTHORIZED);

        let mut edge = EdgeSemantics::default();
        let mut ambiguous = init("C_SignInit", 7, RSA_PSS, 100);
        ambiguous.unambiguous = false;
        edge.observe(&ambiguous);
        assert_eq!(edge.label(), SEMANTIC_UNKNOWN_AMBIGUOUS);

        let mut edge = EdgeSemantics::default();
        let mut count_only = init("C_SignInit", 7, RSA_PSS, 100);
        count_only.count_only = true;
        edge.observe(&count_only);
        assert_eq!(edge.label(), SEMANTIC_UNKNOWN_COUNT_ONLY);

        // Unknown function names are count-only, like `kinds` says.
        let mut edge = EdgeSemantics::default();
        edge.observe(&call("C_NotAStandardFunction", 7, CkRv::OK.0, 100));
        assert_eq!(edge.label(), SEMANTIC_UNKNOWN_COUNT_ONLY);

        // Precedence: unauthorized wins over the other downgrades.
        let mut edge = EdgeSemantics::default();
        edge.observe(&count_only);
        edge.observe(&unauthorized);
        assert_eq!(edge.label(), SEMANTIC_UNKNOWN_UNAUTHORIZED);
    }

    #[test]
    fn unattributable_calls_establish_no_claim_and_name_the_double_load() {
        // F7b: calls the edge cannot attribute to one instance (the
        // registry clears `attributable` on double-loaded edges)
        // establish no claim and render the double-load label.
        let mut edge = EdgeSemantics::default();
        let mut first = init("C_SignInit", 7, RSA_PSS, 100);
        first.attributable = false;
        edge.observe(&first);
        let mut second = init("C_EncryptInit", 7, AES_GCM, 120);
        second.attributable = false;
        edge.observe(&second);
        assert_eq!(edge.calls(), 0);
        assert!(!edge.has_claims());
        assert_eq!(edge.label(), SEMANTIC_UNKNOWN_DOUBLE_LOAD);
        // Precedence: the edge-level attribution failure wins over
        // every call-level cause, in both orders.
        let mut unauthorized = init("C_SignInit", 7, RSA_PSS, 100);
        unauthorized.authorized = false;
        let mut edge = EdgeSemantics::default();
        edge.observe(&unauthorized);
        edge.observe(&first);
        assert_eq!(edge.label(), SEMANTIC_UNKNOWN_DOUBLE_LOAD);
        let mut edge = EdgeSemantics::default();
        edge.observe(&first);
        edge.observe(&unauthorized);
        assert_eq!(edge.label(), SEMANTIC_UNKNOWN_DOUBLE_LOAD);
        // Detection dominates history (F7c): claims established
        // before detection keep their COUNTERS, but the label reads
        // unknown from detection on — no retained claim can name its
        // instance. A later single-load note clears the latch and
        // the claims read observed again.
        let mut edge = EdgeSemantics::default();
        edge.observe(&init("C_SignInit", 7, RSA_PSS, 100));
        edge.observe(&op("C_Sign", 7, 110));
        assert_eq!(edge.label(), SEMANTIC_OBSERVED);
        edge.mark_double_load();
        assert_eq!(edge.label(), SEMANTIC_UNKNOWN_DOUBLE_LOAD);
        assert_eq!((edge.started(), edge.completed()), (1, 1));
        edge.observe(&second);
        assert_eq!(edge.label(), SEMANTIC_UNKNOWN_DOUBLE_LOAD);
        assert_eq!((edge.started(), edge.completed()), (1, 1));
        edge.clear_double_load();
        assert_eq!(edge.label(), SEMANTIC_OBSERVED);
    }

    #[test]
    fn direct_call_starts_and_finishes_in_one_call() {
        let mut edge = EdgeSemantics::default();
        edge.observe(&init("C_GenerateKey", 7, AES_GCM, 100));
        assert_eq!((edge.calls(), edge.started(), edge.completed()), (1, 1, 1));
        assert!(!edge.has_live_operations());
        assert!(edge.mechanisms()[&AES_GCM].ops.contains("generate_key"));
        let failed = SemanticCall {
            rv: CkRv::GENERAL_ERROR.0,
            ..init("C_GenerateKey", 7, AES_GCM, 110)
        };
        edge.observe(&failed);
        assert_eq!((edge.calls(), edge.started(), edge.completed()), (2, 1, 1));
    }

    #[test]
    fn pending_call_completes_through_async_complete() {
        let mut edge = EdgeSemantics::default();
        edge.observe(&init("C_SignInit", 7, RSA_PSS, 100));
        let mut pending = op("C_Sign", 7, 110);
        pending.rv = CkRv::PENDING.0;
        edge.observe(&pending);
        assert!(edge.has_live_operations());
        // The pending outcome is unknown: no attribution yet.
        assert_eq!(edge.mechanisms()[&RSA_PSS].calls, 1);
        let mut complete = call("C_AsyncComplete", 7, CkRv::OK.0, 120);
        complete.target_function = crate::kinds::function_id("C_Sign").unwrap();
        edge.observe(&complete);
        assert_eq!((edge.calls(), edge.started(), edge.completed()), (3, 1, 1));
        assert_eq!(edge.mechanisms()[&RSA_PSS].calls, 2);
        assert!(!edge.has_live_operations());
    }

    #[test]
    fn pending_init_creates_its_operation_at_completion() {
        let mut edge = EdgeSemantics::default();
        let mut pending = init("C_SignInit", 7, RSA_PSS, 100);
        pending.rv = CkRv::PENDING.0;
        edge.observe(&pending);
        // A pending Init is not an operation yet: no machine, no
        // mechanism claim — the outcome is still unknown.
        assert_eq!(edge.started(), 0);
        assert!(edge.mechanisms().is_empty());
        assert!(!edge.has_live_operations());
        let mut complete = call("C_AsyncComplete", 7, CkRv::OK.0, 110);
        complete.target_function = crate::kinds::function_id("C_SignInit").unwrap();
        edge.observe(&complete);
        assert_eq!((edge.calls(), edge.started()), (2, 1));
        assert!(edge.has_live_operations());
        assert_eq!(edge.mechanisms()[&RSA_PSS].calls, 1);
        // An error completion is a failed Init: still no operation.
        let mut edge = EdgeSemantics::default();
        edge.observe(&pending);
        let mut failed = call("C_AsyncComplete", 7, CkRv::GENERAL_ERROR.0, 110);
        failed.target_function = crate::kinds::function_id("C_SignInit").unwrap();
        edge.observe(&failed);
        assert_eq!((edge.calls(), edge.started()), (2, 0));
        assert!(edge.mechanisms().is_empty());
    }

    #[test]
    fn pending_direct_completes_at_completion() {
        let mut edge = EdgeSemantics::default();
        let mut pending = init("C_GenerateKey", 7, AES_GCM, 100);
        pending.rv = CkRv::PENDING.0;
        edge.observe(&pending);
        assert_eq!((edge.started(), edge.completed()), (0, 0));
        let mut complete = call("C_AsyncComplete", 7, CkRv::OK.0, 110);
        complete.target_function = crate::kinds::function_id("C_GenerateKey").unwrap();
        edge.observe(&complete);
        assert_eq!((edge.calls(), edge.started(), edge.completed()), (2, 1, 1));
        assert!(edge.mechanisms()[&AES_GCM].ops.contains("generate_key"));
    }

    #[test]
    fn async_join_moves_custody_across_sessions() {
        let mut edge = EdgeSemantics::default();
        edge.observe(&call("C_OpenSession", 7, CkRv::OK.0, 90));
        edge.observe(&call("C_OpenSession", 8, CkRv::OK.0, 95));
        edge.observe(&init("C_SignInit", 7, RSA_PSS, 100));
        let mut pending = op("C_Sign", 7, 110);
        pending.rv = CkRv::PENDING.0;
        edge.observe(&pending);
        let sign_id = crate::kinds::function_id("C_Sign").unwrap();
        let mut get_id = call("C_AsyncGetID", 7, CkRv::OK.0, 120);
        get_id.target_function = sign_id;
        get_id.async_value = 42;
        edge.observe(&get_id);
        // Completion on the originating session replays the detached
        // call against its machine.
        let mut complete = call("C_AsyncComplete", 7, CkRv::OK.0, 130);
        complete.target_function = sign_id;
        edge.observe(&complete);
        assert_eq!(edge.completed(), 1);
        assert_eq!(edge.orphans(), 0);

        // A second operation detaches, then session 8 joins it.
        edge.observe(&init("C_SignInit", 7, RSA_PSS, 140));
        let mut pending = op("C_Sign", 7, 150);
        pending.rv = CkRv::PENDING.0;
        edge.observe(&pending);
        let mut get_id = call("C_AsyncGetID", 7, CkRv::OK.0, 160);
        get_id.target_function = sign_id;
        get_id.async_value = 43;
        edge.observe(&get_id);
        let mut join = call("C_AsyncJoin", 8, CkRv::OK.0, 170);
        join.target_function = sign_id;
        join.async_value = 43;
        edge.observe(&join);
        // Completion on the JOINING session cannot reach the machine
        // on session 7: completions apply on the completing session
        // only (mirroring `complete_pending`), so this orphans rather
        // than joining across sessions — and the machine stays live
        // until session 7 ends it.
        let mut complete = call("C_AsyncComplete", 8, CkRv::OK.0, 180);
        complete.target_function = sign_id;
        edge.observe(&complete);
        assert_eq!(edge.completed(), 1);
        assert_eq!(edge.orphans(), 1);
        assert!(edge.has_live_operations());
        edge.observe(&call("C_CloseSession", 7, CkRv::OK.0, 190));
        assert_eq!(edge.cancelled(), 1);
        // Joining an unissued id invents nothing.
        let mut bogus = call("C_AsyncJoin", 8, CkRv::OK.0, 200);
        bogus.target_function = sign_id;
        bogus.async_value = 44;
        edge.observe(&bogus);
        assert_eq!(edge.orphans(), 2);
    }

    #[test]
    fn same_origin_position_truth_table() {
        // Same origin means equal carried positions; an unknown
        // (S1Only) side never confirms.
        assert!(same_origin_position(Some(900), Some(900)));
        assert!(!same_origin_position(Some(900), Some(901)));
        assert!(!same_origin_position(Some(900), None));
        assert!(!same_origin_position(None, Some(900)));
        assert!(!same_origin_position(None, None));
    }

    #[test]
    fn queued_pending_carries_no_origin_position() {
        // S1Only queueing stores no origin position; Joint replay
        // will supply it (Activation wires the channel).
        let mut edge = EdgeSemantics::default();
        let sign_id = crate::kinds::function_id("C_Sign").unwrap();
        let mut pending = op("C_Sign", 7, 110);
        pending.rv = CkRv::PENDING.0;
        edge.observe(&pending);
        assert_eq!(edge.pending[&(7, sign_id)].origin_pos, None);
    }

    #[test]
    fn get_id_carries_origin_position_to_detached() {
        // A Joint-replayed original's H0 position rides with its
        // record across the GetID mint, never re-snapshotted.
        let mut edge = EdgeSemantics::default();
        edge.observe(&call("C_OpenSession", 7, CkRv::OK.0, 90));
        let sign_id = crate::kinds::function_id("C_Sign").unwrap();
        let mut pending = op("C_Sign", 7, 110);
        pending.rv = CkRv::PENDING.0;
        edge.observe(&pending);
        edge.pending
            .get_mut(&(7, sign_id))
            .expect("queued")
            .origin_pos = Some(900);
        let mut get_id = call("C_AsyncGetID", 7, CkRv::OK.0, 120);
        get_id.target_function = sign_id;
        get_id.async_value = 42;
        edge.observe(&get_id);
        assert_eq!(edge.detached.len(), 1);
        let id = edge.detached.values().next().expect("detached");
        assert_eq!(id.owner, Some(7));
        assert_eq!(id.origin_pos, Some(900));
    }

    #[test]
    fn completion_after_replacement_init_orphans_rather_than_joining() {
        // F2: Init(M1) → Sign(PENDING) → competing Init(M2) →
        // AsyncComplete(Sign, OK). The stale completion must not
        // finish or attribute to M2's replacement operation.
        let mut edge = EdgeSemantics::default();
        edge.observe(&init("C_SignInit", 7, RSA_PSS, 100));
        let mut pending = op("C_Sign", 7, 110);
        pending.rv = CkRv::PENDING.0;
        edge.observe(&pending);
        edge.observe(&init("C_SignInit", 7, AES_GCM, 120));
        assert_eq!(edge.cancelled(), 1, "replacement cancels M1");
        let mut complete = call("C_AsyncComplete", 7, CkRv::OK.0, 130);
        complete.target_function = crate::kinds::function_id("C_Sign").unwrap();
        edge.observe(&complete);
        assert_eq!(edge.completed(), 0, "stale completion finishes nothing");
        assert_eq!(edge.orphans(), 1, "stale completion is counted");
        assert!(edge.has_live_operations(), "M2's machine stays live");
        // M2's machine completes only via its own call — and the stale
        // call was never attributed to either mechanism.
        edge.observe(&op("C_Sign", 7, 140));
        assert_eq!(edge.completed(), 1);
        assert_eq!(edge.mechanisms()[&AES_GCM].calls, 2);
        assert_eq!(edge.mechanisms()[&RSA_PSS].calls, 1);
    }

    #[test]
    fn joined_completion_into_busy_receiver_orphans() {
        // F2: session 7 detaches a pending Sign; session 8 holds its OWN
        // initialized Sign; session 8 joins, then completes. The joined
        // completion must not consume 8's unrelated machine.
        let mut edge = EdgeSemantics::default();
        edge.observe(&call("C_OpenSession", 7, CkRv::OK.0, 90));
        edge.observe(&call("C_OpenSession", 8, CkRv::OK.0, 95));
        edge.observe(&init("C_SignInit", 7, RSA_PSS, 100));
        let mut pending = op("C_Sign", 7, 110);
        pending.rv = CkRv::PENDING.0;
        edge.observe(&pending);
        let sign_id = crate::kinds::function_id("C_Sign").unwrap();
        let mut get_id = call("C_AsyncGetID", 7, CkRv::OK.0, 120);
        get_id.target_function = sign_id;
        get_id.async_value = 42;
        edge.observe(&get_id);
        edge.observe(&init("C_SignInit", 8, AES_GCM, 130));
        let mut join = call("C_AsyncJoin", 8, CkRv::OK.0, 140);
        join.target_function = sign_id;
        join.async_value = 42;
        edge.observe(&join);
        let mut complete = call("C_AsyncComplete", 8, CkRv::OK.0, 150);
        complete.target_function = sign_id;
        edge.observe(&complete);
        assert_eq!(edge.completed(), 0, "joined completion consumes nothing");
        assert_eq!(edge.orphans(), 1);
        assert_eq!(
            edge.active_summary(),
            vec![("sign".to_string(), OpState::Initialized, 2)],
            "both sessions' machines stay live"
        );
        // Each session ends its own operation normally afterwards.
        edge.observe(&op("C_Sign", 7, 160));
        edge.observe(&op("C_Sign", 8, 170));
        assert_eq!(edge.completed(), 2);
    }

    #[test]
    fn message_based_flow_tracks_its_own_categories() {
        let mut edge = EdgeSemantics::default();
        edge.observe(&init("C_MessageSignInit", 7, RSA_PSS, 100));
        assert_eq!(
            edge.active_summary(),
            vec![("message_sign".to_string(), OpState::Initialized, 1)]
        );
        edge.observe(&op("C_SignMessage", 7, 110));
        assert!(edge.has_live_operations());
        edge.observe(&op("C_MessageSignFinal", 7, 120));
        assert_eq!((edge.calls(), edge.started(), edge.completed()), (3, 1, 1));
        assert!(edge.mechanisms()[&RSA_PSS].ops.contains("message_sign"));
    }

    #[test]
    fn error_termination_ends_failed_and_reconciles() {
        let mut edge = EdgeSemantics::default();
        edge.observe(&init("C_VerifyInit", 7, RSA_PSS, 100));
        edge.observe(&call("C_Verify", 7, CkRv::SIGNATURE_INVALID.0, 110));
        assert_eq!(edge.failed(), 1);
        assert_eq!(edge.completed(), 0);
        edge.observe(&init("C_SignInit", 7, RSA_PSS, 120));
        edge.observe(&call("C_Sign", 7, CkRv::OPERATION_NOT_INITIALIZED.0, 130));
        assert_eq!(edge.unknown(), 1);
        assert_eq!(edge.evidence().state_reconciliations, 1);
        assert!(!edge.has_live_operations());
    }

    #[test]
    fn bounds_refuse_new_keys_with_accounting() {
        let mut edge = EdgeSemantics::default();
        let mut refused = 0;
        for index in 0..(MAX_EDGE_MECHANISMS + 5) {
            refused += edge.observe(&init("C_SignInit", 7, 0x1000 + index as u64, 100));
        }
        assert_eq!(edge.mechanisms().len(), MAX_EDGE_MECHANISMS);
        assert_eq!(edge.dropped(), 5);
        assert_eq!(refused, 5, "observe reports this call's refusals");
    }

    #[test]
    fn rv_names_come_from_the_registered_table() {
        assert_eq!(rv_name(CkRv::OK.0), Some("CKR_OK".to_string()));
        assert_eq!(
            rv_name(CkRv::BUFFER_TOO_SMALL.0),
            Some("CKR_BUFFER_TOO_SMALL".to_string())
        );
        assert_eq!(rv_name(0xdead_beef), None);
    }

    #[test]
    fn context_specific_login_spellings_preserve_the_slot() {
        // Both login spellings with user type 2 authenticate one
        // operation context, never the slot; any other user type,
        // return or function keeps retiring it.
        for function in ["C_Login", "C_LoginUser"] {
            let exempt = SemanticCall {
                user_type: 2,
                ..call(function, 7, CkRv::OK.0, 100)
            };
            assert!(
                !EdgeSemantics::auth_retires_slot(&exempt),
                "{function}/2 must not retire the slot"
            );
            let normal = SemanticCall {
                user_type: 1,
                ..call(function, 7, CkRv::OK.0, 100)
            };
            assert!(
                EdgeSemantics::auth_retires_slot(&normal),
                "{function}/1 retires the slot"
            );
            let locked = SemanticCall {
                user_type: 2,
                ..call(function, 7, CkRv::PIN_LOCKED.0, 100)
            };
            assert!(
                EdgeSemantics::auth_retires_slot(&locked),
                "{function}/2 without OK still retires the slot"
            );
        }
        let logout = SemanticCall {
            user_type: 2,
            ..call("C_Logout", 7, CkRv::OK.0, 100)
        };
        assert!(
            EdgeSemantics::auth_retires_slot(&logout),
            "a logout is never the login exemption"
        );
    }

    #[test]
    fn context_specific_login_user_preserves_slot_machines() {
        let mut edge = EdgeSemantics::default();
        edge.observe(&call("C_OpenSession", 7, CkRv::OK.0, 90));
        edge.observe(&call("C_OpenSession", 8, CkRv::OK.0, 95));
        edge.observe(&init("C_SignInit", 8, RSA_PSS, 100));
        assert!(edge.has_live_operations());
        let context_login = SemanticCall {
            user_type: 2,
            ..call("C_LoginUser", 7, CkRv::OK.0, 110)
        };
        edge.observe(&context_login);
        assert!(
            edge.has_live_operations(),
            "a context-specific C_LoginUser on session 7 must not clear session 8's machine"
        );
        assert_eq!(edge.cancelled(), 0);
        let normal_login = SemanticCall {
            user_type: 1,
            ..call("C_LoginUser", 7, CkRv::OK.0, 120)
        };
        edge.observe(&normal_login);
        assert!(!edge.has_live_operations());
        assert_eq!(edge.cancelled(), 1);
    }

    fn seed_edge(edge: &mut EdgeSemantics, seed: u64) {
        let mut state = seed.wrapping_add(0x1234_5678_9abc_def1);
        let mut next = || {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            state = state.wrapping_mul(0x2545_f491_4f6c_dd1d);
            state
        };
        for index in 0..(20 + (next() % 40)) {
            let session = 1 + (next() % 8);
            let function = match next() % 6 {
                0 => "C_OpenSession",
                1 => "C_SignInit",
                2 => "C_EncryptInit",
                3 => "C_Sign",
                4 => "C_CloseSession",
                _ => "C_Login",
            };
            let ts = 100 + index * 10;
            if function.ends_with("Init") {
                edge.observe(&init(function, session, RSA_PSS, ts));
            } else {
                edge.observe(&call(function, session, CkRv::OK.0, ts));
            }
        }
    }

    fn retiring_calls() -> Vec<SemanticCall> {
        vec![
            call("C_Finalize", SESSION_NONE, CkRv::OK.0, 10_000),
            call("C_Sign", 3, CkRv::CRYPTOKI_NOT_INITIALIZED.0, 10_010),
            call("C_CloseSession", 2, CkRv::OK.0, 10_020),
            call("C_CloseAllSessions", 1, CkRv::OK.0, 10_030),
            call("C_Login", 4, CkRv::OK.0, 10_040),
            call("C_Logout", 4, CkRv::OK.0, 10_050),
            SemanticCall {
                flags: crate::semantics::KNOWN_CANCEL_FLAGS & 0x3,
                ..call("C_SessionCancel", 2, CkRv::OK.0, 10_060)
            },
            call("C_SetOperationState", 5, CkRv::OK.0, 10_070),
            call("C_Sign", 6, CkRv::SESSION_CLOSED.0, 10_080),
            call("C_OpenSession", 7, CkRv::OK.0, 10_090),
            call("C_SignUpdate", 3, CkRv::PENDING.0, 10_100),
        ]
    }
