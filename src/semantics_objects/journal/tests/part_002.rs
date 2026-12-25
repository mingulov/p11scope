
/// Producer field audit for P0a (no journal producer is activated):
///
/// - START image, slot/slot-id, flags and user type survive fill_call_event
///   exactly; the BEGIN also retains the entry IP/stamp and H7 inputs.
/// - START's entry time becomes BEGIN.entry_ns; END has return time and
///   the duration measured from that original entry.
/// - H7 absent session is 0/status 0; S1's absent word is SESSION_NONE.
///   OpenSession alone can replace that word after a successful out-read.
/// - Safe entry retains MECH_NONE and its pointer. capture_return_facts
///   can set VALUE or UNREADABLE; the optional unsafe entry can already
///   hold either state. Mechanism bits are an enum, not a monotonic mask.
/// - Return preserves output/async-session bits. Only mechanism state,
///   ARG_READ_FAILURE and ASYNC_VALUE_UNREADABLE can change there.
///
/// The S1 bytes below come from the actual shared return constructor,
/// not payload_for's equality-by-copy fixture. H7 tails still use the
/// existing validated fixture; this is not a live BEGIN producer proof.
fn producer_agreement_pair(
    name: &str,
    rewrite: impl FnOnce(
        &mut p11scope_ebpf_common::CallStart,
        &mut p11scope_ebpf_common::object_flow::ReturnEventFacts,
    ),
) -> ([u8; 224], [u8; 632]) {
    use p11scope_ebpf_common::object_capture::handle_status;
    use p11scope_ebpf_common::object_flow::{ReturnEventFacts, fill_call_event};
    use p11scope_ebpf_common::{ARG_NONE, CallStart, EventRecord, MECH_NONE, SESSION_NONE};
    assert!(matches!(
        name,
        "C_SignInit"
            | "C_OpenSession"
            | "C_Initialize"
            | "C_Finalize"
            | "C_CloseAllSessions"
            | "C_CreateObject"
            | "C_GetSessionInfo"
            | "C_AsyncGetID"
    ));
    let function = function_id(name);
    let semantics = crate::kinds::DESCRIPTORS[function as usize + 1];
    let rows = publish_object_descriptors();
    let mut begin = begin_bytes(1, 1, function, 0);
    // The generic BEGIN helper leaves inputs absent. Actual H7 entry
    // capture gives every descriptor-present nonzero handle VALUE;
    // the END tail must carry that same entry observation.
    for (index, argument) in rows[function as usize + 1].input_args.iter().enumerate() {
        if *argument != ARG_NONE {
            put_u64(&mut begin, 88 + 8 * index, SESSION + index as u64);
            begin[126 + index] = handle_status::VALUE;
        }
    }
    let entry_ns = u64::from_le_bytes(begin[48..56].try_into().unwrap());
    let mut start = CallStart {
        ts_ns: entry_ns,
        session: if semantics.session_arg == ARG_NONE {
            SESSION_NONE
        } else {
            SESSION
        },
        slot_id: if semantics.slot_arg == ARG_NONE {
            0
        } else {
            SLOT_ID
        },
        mechanism: MECH_NONE,
        mechanism_ptr: if semantics.mechanism_arg == ARG_NONE {
            0
        } else {
            0x1000
        },
        flags: if semantics.flags_arg == ARG_NONE {
            0
        } else {
            4
        },
        user_type: p11scope_ebpf_common::LoginUserType::NONE,
        target_function: function,
        image: ImageIdentity {
            task_cookie: COOKIE,
            exec_id: EXEC,
        },
        ..Default::default()
    };
    if semantics.output_arg != ARG_NONE {
        start.capture |= capture::OUTPUT_NON_NULL;
        if semantics.lifecycle == p11scope_ebpf_common::lifecycle::OPEN_SESSION {
            start.out_ptr = 0x2000;
        }
    }
    let mut facts = ReturnEventFacts {
        ts_ns: entry_ns + 100,
        duration_ns: 100,
        rv: 0,
        mechanism: if start.mechanism_ptr == 0 {
            MECH_NONE
        } else {
            1
        },
        session: if start.out_ptr == 0 {
            start.session
        } else {
            0x9090
        },
        async_value: 0,
        capture_flags: if start.mechanism_ptr == 0 {
            start.capture
        } else {
            (start.capture & !capture::MECHANISM_MASK) | capture::MECHANISM_VALUE
        },
        pid_tgid: invocation_pid(1),
        cgroup_id: 1,
        root_affiliation: 0,
    };
    rewrite(&mut start, &mut facts);
    put_u64(
        &mut begin,
        80,
        if start.session == SESSION_NONE {
            0
        } else {
            start.session
        },
    );
    begin[125] = u8::from(start.session != SESSION_NONE);
    put_u64(&mut begin, 112, start.mechanism);
    put_u32(&mut begin, 120, start.capture);
    put_u64(&mut begin, 200, start.slot_id);
    put_u64(&mut begin, 208, start.flags);
    put_u32(&mut begin, 216, start.user_type.code());

    let mut base = EventRecord::default();
    // SAFETY: exclusively owned, aligned Event; the production helper
    // fills every byte of this padding-free wire value.
    unsafe {
        fill_call_event(
            &mut base.event,
            &start,
            u32::from_le_bytes(begin[104..108].try_into().unwrap()),
            &facts,
        )
    };
    base.continuity.entry_ip = ENTRY_IP;
    base.continuity.entry_stamp = InstanceStamp {
        epoch: 7,
        global: 8,
        fault: 9,
        file_slot_plus1: 3,
        flags: STAMP_VALID,
    };
    base.continuity.return_stamp = base.continuity.entry_stamp;
    let action = rows[function as usize + 1].action;
    let mut end = if action == 0 {
        end_bytes_absent(&begin, facts.rv, ENTRY_NS + 100)
    } else {
        end_bytes(&begin, action, facts.rv, ENTRY_NS + 100)
    };
    // SAFETY: EventRecord is the initialized, padding-free 368-byte
    // kernel wire value, with the same layout pinned by common tests.
    let bytes = unsafe {
        std::slice::from_raw_parts(
            (&base as *const EventRecord).cast::<u8>(),
            std::mem::size_of::<EventRecord>(),
        )
    };
    end[24..24 + bytes.len()].copy_from_slice(bytes);
    (begin, end)
}

fn producer_pair_agrees(begin: &[u8; 224], end: &[u8; 632]) -> bool {
    let rows = publish_object_descriptors();
    let JournalRecord::Begin(begin) =
        decode_journal_record(begin, &rows).expect("valid producer BEGIN")
    else {
        panic!("BEGIN shape")
    };
    let JournalRecord::End(end) = decode_journal_record(end, &rows).expect("valid producer END")
    else {
        panic!("END shape")
    };
    end_agrees_with_begin(&begin, &end)
}

#[test]
fn object_journal_agreement_accepts_producer_return_rewrites() {
    for name in [
        "C_SignInit",
        "C_OpenSession",
        "C_Finalize",
        "C_CloseAllSessions",
    ] {
        let (begin, end) = producer_agreement_pair(name, |_, _| {});
        assert!(
            producer_pair_agrees(&begin, &end),
            "legitimate return rewrite: {name}"
        );
    }
}

#[test]
fn object_journal_agreement_accepts_producer_unsafe_mechanism_transitions() {
    for entry_readable in [true, false] {
        let (begin, end) = producer_agreement_pair("C_SignInit", |start, facts| {
            if entry_readable {
                start.mechanism = 1;
                start.capture =
                    (start.capture & !capture::MECHANISM_MASK) | capture::MECHANISM_VALUE;
                facts.mechanism = 1;
                facts.capture_flags = (facts.capture_flags & !capture::MECHANISM_MASK)
                    | capture::MECHANISM_UNREADABLE
                    | capture::ARG_READ_FAILURE;
            } else {
                start.capture = (start.capture & !capture::MECHANISM_MASK)
                    | capture::MECHANISM_UNREADABLE
                    | capture::ARG_READ_FAILURE;
                facts.capture_flags |= capture::ARG_READ_FAILURE;
            }
        });
        assert!(
            producer_pair_agrees(&begin, &end),
            "entry readable={entry_readable}"
        );
    }
}

#[test]
fn object_journal_agreement_accepts_safe_unreadable_mechanism_return() {
    let (begin, end) = producer_agreement_pair("C_SignInit", |_, facts| {
        facts.mechanism = p11scope_ebpf_common::MECH_NONE;
        facts.capture_flags = (facts.capture_flags & !capture::MECHANISM_MASK)
            | capture::MECHANISM_UNREADABLE
            | capture::ARG_READ_FAILURE;
    });
    assert!(producer_pair_agrees(&begin, &end));
}

#[test]
fn object_journal_agreement_accepts_producer_open_session_outcomes() {
    use p11scope_ebpf_common::SESSION_NONE;
    for outcome in [
        "pending-out-read",
        "failed-rv",
        "null-out",
        "entry-unreadable-out",
        "return-unreadable-word",
    ] {
        let (begin, end) = producer_agreement_pair("C_OpenSession", |start, facts| match outcome {
            "pending-out-read" => facts.rv = 0x204,
            "failed-rv" => {
                facts.rv = 5;
                facts.session = SESSION_NONE;
            }
            "null-out" | "entry-unreadable-out" => {
                start.out_ptr = 0;
                start.capture = if outcome == "null-out" {
                    capture::OUTPUT_NULL
                } else {
                    capture::OUTPUT_UNREADABLE | capture::ARG_READ_FAILURE
                };
                facts.capture_flags = start.capture;
                facts.session = SESSION_NONE;
            }
            "return-unreadable-word" => facts.session = SESSION_NONE,
            _ => unreachable!(),
        });
        assert!(
            producer_pair_agrees(&begin, &end),
            "legitimate OpenSession outcome: {outcome}"
        );
    }
}

#[test]
fn object_journal_agreement_keeps_producer_identity_exact() {
    for name in ["C_CreateObject", "C_GetSessionInfo"] {
        let (begin, end) = producer_agreement_pair(name, |_, _| {});
        assert!(
            producer_pair_agrees(&begin, &end),
            "unchanged producer call agrees: {name}"
        );
        for offset in [16, 32, 40, 56, 104, 112, 288, 296, 328, 336] {
            let mut changed = end;
            changed[24 + offset] ^= 1;
            assert!(
                !producer_pair_agrees(&begin, &changed),
                "immutable {name} field at {offset}"
            );
        }
    }
}

#[test]
fn object_journal_producer_ordinary_matching_keeps_entry_and_session_exact() {
    use p11scope_ebpf_common::SESSION_NONE;
    let (begin, end) = producer_agreement_pair("C_GetSessionInfo", |_, _| {});
    for session in [0, SESSION_NONE] {
        let mut changed = end;
        put_u64(&mut changed, 24 + 32, session);
        assert!(
            !producer_pair_agrees(&begin, &changed),
            "GetSessionInfo is not sessionless: {session}"
        );
    }
    let rows = publish_object_descriptors();
    let JournalRecord::Begin(begin) = decode_journal_record(&begin, &rows).unwrap() else {
        panic!("BEGIN")
    };
    let JournalRecord::End(end) = decode_journal_record(&end, &rows).unwrap() else {
        panic!("END")
    };
    let event = end.payload_base().event;
    assert!(ordinary_matches_begin(&event, 2, &begin, 1));
    let mut wrong_entry = event;
    wrong_entry.duration_ns += 1;
    assert!(
        !ordinary_matches_begin(&wrong_entry, 2, &begin, 1),
        "a later return with another entry is not corroboration"
    );
    for session in [0, SESSION_NONE, event.session ^ 1] {
        let mut changed = event;
        changed.session = session;
        assert!(
            !ordinary_matches_begin(&changed, 2, &begin, 1),
            "session argument 0 remains exact: {session}"
        );
    }
}

/// Test-only refused-BEGIN mirror of the production capacity-refusal
/// path: the same cut and identity the adapter would retain.
fn refused_of_begin(begin: &ValidatedJournalBegin, cut: u64) -> RefusedBegin {
    RefusedBegin::of_begin(cut, begin, (begin.image_cookie(), begin.image_exec()))
}

/// Decode one producer pair into its BEGIN plus the preserved CALL
/// (the END's embedded ordinary return event) for the ordinary
/// corroboration twins.
fn ordinary_match_pair(
    name: &str,
    rewrite: impl FnOnce(
        &mut p11scope_ebpf_common::CallStart,
        &mut p11scope_ebpf_common::object_flow::ReturnEventFacts,
    ),
) -> (ValidatedJournalBegin, Event) {
    let (begin_bytes, end_bytes) = producer_agreement_pair(name, rewrite);
    let rows = publish_object_descriptors();
    let JournalRecord::Begin(begin) = decode_journal_record(&begin_bytes, &rows).unwrap() else {
        panic!("BEGIN")
    };
    let JournalRecord::End(end) = decode_journal_record(&end_bytes, &rows).unwrap() else {
        panic!("END")
    };
    (begin, end.payload_base().event)
}

#[test]
fn object_journal_ordinary_matching_accepts_get_id_value_unreadable_on_ok() {
    // A GetID whose END was lost carries bit 6 only on its preserved
    // CALL; it must still corroborate its BEGIN (open or refused).
    // The claim fingerprint is a separate exact check, so this alone
    // does not release a seal hold. Unreachable in production today:
    // async controls are negative-only, never admitted to the
    // open/refused tables.
    assert_eq!(
        endpoint_class(function_id("C_AsyncGetID")),
        Some(EndpointClass::NegativeOnlyAffecting),
        "the exemption is a no-op until async controls are tracked"
    );
    let (begin, event) = ordinary_match_pair("C_AsyncGetID", |_, facts| {
        facts.capture_flags |= capture::ASYNC_VALUE_UNREADABLE;
    });
    assert!(ordinary_matches_begin(&event, 2, &begin, 1));
    assert!(ordinary_matches_refused(
        &event,
        2,
        &refused_of_begin(&begin, 1)
    ));
}

#[test]
fn object_journal_ordinary_matching_refuses_value_unreadable_elsewhere() {
    // The bit-6 allowance is GetID+OK with the mechanism word
    // unchanged: any other function, a failed return, bit 6 beside
    // another change, or a changed mechanism still refuses on both
    // ordinary matchers.
    for shape in [
        "other-function",
        "failed-get-id",
        "bit-beside-another-change",
        "changed-mechanism",
    ] {
        let name = if shape == "other-function" {
            "C_GetSessionInfo"
        } else {
            "C_AsyncGetID"
        };
        let (begin, event) = ordinary_match_pair(name, |_, facts| {
            facts.capture_flags |= capture::ASYNC_VALUE_UNREADABLE;
            match shape {
                "failed-get-id" => facts.rv = 5,
                "bit-beside-another-change" => {
                    facts.capture_flags |= capture::ARG_READ_FAILURE;
                }
                "changed-mechanism" => facts.mechanism ^= 1,
                _ => {}
            }
        });
        assert!(
            !ordinary_matches_begin(&event, 2, &begin, 1),
            "open BEGIN: {shape}"
        );
        assert!(
            !ordinary_matches_refused(&event, 2, &refused_of_begin(&begin, 1)),
            "refused BEGIN: {shape}"
        );
    }
}

#[test]
fn object_journal_agreement_refuses_unrelated_return_capture_changes() {
    let (begin, end) = producer_agreement_pair("C_CreateObject", |_, facts| {
        facts.capture_flags |= capture::ARG_READ_FAILURE;
    });
    assert!(
        !producer_pair_agrees(&begin, &end),
        "no mechanism-read failure on CreateObject"
    );
    for added in [capture::OUTPUT_NON_NULL, capture::ASYNC_SESSION] {
        let (begin, end) = producer_agreement_pair("C_SignInit", |_, facts| {
            facts.capture_flags |= added;
        });
        assert!(
            !producer_pair_agrees(&begin, &end),
            "entry-only capture bit {added}"
        );
    }
    let (begin, end) = producer_agreement_pair("C_SignInit", |start, facts| {
        start.mechanism = 0;
        start.capture = (start.capture & !capture::MECHANISM_MASK) | capture::MECHANISM_VALUE;
        facts.mechanism = 1;
    });
    assert!(
        !producer_pair_agrees(&begin, &end),
        "mechanism zero is a captured value, not NONE"
    );
}

#[test]
fn object_journal_agreement_refuses_unregistered_bit_beside_non_value() {
    // The journal lane never produces the unregistered bit (the
    // Detailed object alone publishes it): beside any non-VALUE
    // state it is a malformed return, and beside VALUE the
    // unproduced-transitions pin refuses it too.
    for state in [
        capture::MECHANISM_NONE,
        capture::MECHANISM_NULL,
        capture::MECHANISM_UNREADABLE,
    ] {
        let (begin, end) = producer_agreement_pair("C_SignInit", |_, facts| {
            facts.capture_flags = (facts.capture_flags & !capture::MECHANISM_MASK)
                | state
                | capture::MECHANISM_UNREGISTERED;
        });
        assert!(
            !producer_pair_agrees(&begin, &end),
            "unregistered bit beside non-VALUE state {state}"
        );
    }
}

#[test]
fn object_journal_begin_carrying_unregistered_bit_refuses_at_decode() {
    // No entry path publishes the bit: the frozen BEGIN
    // CAPTURE_MASK refuses a capture word carrying it.
    let rows = publish_object_descriptors();
    let (mut begin, _) = producer_agreement_pair("C_SignInit", |_, _| {});
    let word = u32::from_le_bytes(begin[120..124].try_into().unwrap());
    begin[120..124].copy_from_slice(&(word | capture::MECHANISM_UNREGISTERED).to_le_bytes());
    assert!(decode_journal_record(&begin, &rows).is_none());
}

#[test]
fn object_journal_agreement_refuses_unwritten_open_session_results() {
    let (begin, end) = producer_agreement_pair("C_OpenSession", |_, facts| {
        facts.rv = 5;
    });
    assert!(
        !producer_pair_agrees(&begin, &end),
        "failed return cannot rewrite session"
    );
    let (begin, end) = producer_agreement_pair("C_OpenSession", |start, facts| {
        start.out_ptr = 0;
        start.capture = capture::OUTPUT_NULL;
        facts.capture_flags = start.capture;
    });
    assert!(
        !producer_pair_agrees(&begin, &end),
        "NULL out-pointer cannot supply a new handle"
    );
}

#[test]
fn object_journal_return_rewrites_follow_native_rv_and_output_gates() {
    for rv in [0, 0x204, 5, 0x150] {
        let (begin, end) = producer_agreement_pair("C_SignInit", |_, facts| facts.rv = rv);
        assert_eq!(producer_pair_agrees(&begin, &end), matches!(rv, 0 | 0x204));
        let (begin, end) = producer_agreement_pair("C_OpenSession", |_, facts| facts.rv = rv);
        assert_eq!(producer_pair_agrees(&begin, &end), matches!(rv, 0 | 0x204));
    }
    for output in [
        capture::OUTPUT_NONE,
        capture::OUTPUT_NULL,
        capture::OUTPUT_UNREADABLE,
    ] {
        let (begin, end) = producer_agreement_pair("C_OpenSession", |start, facts| {
            start.out_ptr = 0;
            start.capture = output;
            facts.capture_flags = output;
        });
        assert!(!producer_pair_agrees(&begin, &end));
    }
    for status in [
        p11scope_ebpf_common::object_capture::handle_status::UNREADABLE,
        p11scope_ebpf_common::object_capture::handle_status::INVALID_SPAN,
    ] {
        let (mut begin, end) = producer_agreement_pair("C_Finalize", |_, _| {});
        begin[125] = status;
        assert!(!producer_pair_agrees(&begin, &end), "unknown is not absent");
    }
    let (mut begin, end) = producer_agreement_pair("C_GetSessionInfo", |start, facts| {
        start.session = 0;
        facts.session = 0;
    });
    begin[125] = p11scope_ebpf_common::object_capture::handle_status::INVALID_ZERO;
    assert!(
        producer_pair_agrees(&begin, &end),
        "argument zero stays zero"
    );
}

#[test]
fn object_journal_return_rewrites_keep_captured_zero_and_sentinel_exact() {
    for captured in [0, 1, u64::MAX] {
        for unreadable in [false, true] {
            let (begin, end) = producer_agreement_pair("C_SignInit", |start, facts| {
                start.mechanism = captured;
                start.capture = capture::MECHANISM_VALUE;
                facts.mechanism = captured;
                facts.capture_flags = if unreadable {
                    capture::MECHANISM_UNREADABLE | capture::ARG_READ_FAILURE
                } else {
                    capture::MECHANISM_VALUE
                };
            });
            assert!(producer_pair_agrees(&begin, &end));
        }
        let (begin, end) = producer_agreement_pair("C_SignInit", |start, facts| {
            start.mechanism = captured;
            start.capture = capture::MECHANISM_VALUE;
            facts.mechanism = captured ^ 1;
        });
        assert!(
            !producer_pair_agrees(&begin, &end),
            "captured VALUE={captured}"
        );
    }
}

#[test]
fn object_journal_return_rewrites_refuse_unproduced_capture_transitions() {
    for poison in [
        "cleared-entry-failure",
        "new-success-failure",
        "unreadable-without-failure",
        "null-to-value",
        "unreadable-changed-word",
        "uncaptured-nonsentinel",
        "async-return-bit",
        "unknown-bit",
    ] {
        let (begin, end) = producer_agreement_pair("C_SignInit", |start, facts| match poison {
            "cleared-entry-failure" => {
                start.capture = capture::MECHANISM_UNREADABLE | capture::ARG_READ_FAILURE;
                facts.capture_flags = capture::MECHANISM_VALUE;
            }
            "new-success-failure" => facts.capture_flags |= capture::ARG_READ_FAILURE,
            "unreadable-without-failure" => {
                facts.mechanism = start.mechanism;
                facts.capture_flags = capture::MECHANISM_UNREADABLE;
            }
            "null-to-value" => start.capture = capture::MECHANISM_NULL,
            "unreadable-changed-word" => {
                facts.capture_flags = capture::MECHANISM_UNREADABLE | capture::ARG_READ_FAILURE;
            }
            "uncaptured-nonsentinel" => start.mechanism = 0,
            "async-return-bit" => facts.capture_flags |= capture::ASYNC_VALUE_UNREADABLE,
            "unknown-bit" => facts.capture_flags |= 0x80,
            _ => unreachable!(),
        });
        assert!(!producer_pair_agrees(&begin, &end), "{poison}");
    }
    let (begin, end) = producer_agreement_pair("C_GetSessionInfo", |_, facts| {
        facts.mechanism = 1;
        facts.capture_flags = capture::MECHANISM_VALUE;
    });
    assert!(!producer_pair_agrees(&begin, &end), "no mechanism argument");
}

#[test]
fn object_journal_agreement_accepts_get_id_value_unreadable_on_ok() {
    // Null-output / unreadable-id GetID: an OK return may gain
    // ONLY the value-unreadable bit, with the mechanism word
    // unchanged.
    let (begin, end) = producer_agreement_pair("C_AsyncGetID", |_, facts| {
        facts.capture_flags |= capture::ASYNC_VALUE_UNREADABLE;
    });
    assert!(producer_pair_agrees(&begin, &end));
}

#[test]
fn object_journal_agreement_refuses_value_unreadable_elsewhere() {
    // The bit-6 allowance is GetID+OK only: a failed GetID, any
    // other function, or a cleared bit still refuses — as does bit 6
    // beside any other change.
    let (begin, end) = producer_agreement_pair("C_AsyncGetID", |_, facts| {
        facts.rv = 5;
        facts.capture_flags |= capture::ASYNC_VALUE_UNREADABLE;
    });
    assert!(!producer_pair_agrees(&begin, &end), "failed GetID");
    let (begin, end) = producer_agreement_pair("C_GetSessionInfo", |_, facts| {
        facts.capture_flags |= capture::ASYNC_VALUE_UNREADABLE;
    });
    assert!(!producer_pair_agrees(&begin, &end), "other function");
    let (begin, end) = producer_agreement_pair("C_AsyncGetID", |start, _| {
        start.capture |= capture::ASYNC_VALUE_UNREADABLE;
    });
    assert!(!producer_pair_agrees(&begin, &end), "cleared bit");
    let (begin, end) = producer_agreement_pair("C_AsyncGetID", |_, facts| {
        facts.capture_flags |= capture::ASYNC_VALUE_UNREADABLE | capture::ARG_READ_FAILURE;
    });
    assert!(
        !producer_pair_agrees(&begin, &end),
        "bit beside another change"
    );
    let (begin, end) = producer_agreement_pair("C_AsyncGetID", |_, facts| {
        facts.capture_flags |= capture::ASYNC_VALUE_UNREADABLE;
        facts.mechanism ^= 1;
    });
    assert!(
        !producer_pair_agrees(&begin, &end),
        "bit with changed mechanism"
    );
}

#[test]
fn object_journal_return_rewrites_bound_new_ilp32_words() {
    use p11scope_ebpf_common::object_wire::OBJECT_LAYOUT_ILP32;
    // Structural word-width coverage, not live ILP32 Joint admission.
    for returned in [0, u64::from(u32::MAX), u64::from(u32::MAX) + 1] {
        let (mut begin, end) = producer_agreement_pair("C_OpenSession", |start, facts| {
            start.slot_id = 7;
            facts.session = returned;
        });
        begin[124] = OBJECT_LAYOUT_ILP32;
        assert_eq!(
            producer_pair_agrees(&begin, &end),
            returned <= u64::from(u32::MAX)
        );

        let (mut begin, mut end) = producer_agreement_pair("C_SignInit", |start, facts| {
            start.session = 42;
            facts.session = 42;
            facts.mechanism = returned;
        });
        // Use native-width H7 entry facts as well as the real S1
        // constructor. The mechanism is the only varying return word.
        begin[124] = OBJECT_LAYOUT_ILP32;
        put_u64(&mut begin, 56, 0x4000);
        put_u64(&mut begin, 88, 7);
        put_u64(&mut end, 24 + 328, 0x4000);
        put_u64(&mut end, 24 + 368 + 16, 7);
        end[24 + 368 + 12] = OBJECT_LAYOUT_ILP32;
        assert_eq!(
            producer_pair_agrees(&begin, &end),
            returned <= u64::from(u32::MAX)
        );
        if returned <= u64::from(u32::MAX) {
            end[24 + 368 + 12] = OBJECT_LAYOUT_LP64;
            assert!(!producer_pair_agrees(&begin, &end), "layout is immutable");
        }
    }
}

#[test]
fn object_journal_return_rewrites_preserve_exact_tail_evidence() {
    let (begin, end) = producer_agreement_pair("C_SignInit", |_, _| {});
    assert!(producer_pair_agrees(&begin, &end));
    let mut changed_input = end;
    changed_input[24 + 368 + 16] ^= 1;
    assert!(!producer_pair_agrees(&begin, &changed_input));
    let mut changed_status = end;
    put_u64(&mut changed_status, 24 + 368 + 16, 0);
    changed_status[24 + 368 + 112] =
        p11scope_ebpf_common::object_capture::handle_status::UNREADABLE;
    assert!(!producer_pair_agrees(&begin, &changed_status));
    let mut changed_descriptor = end;
    put_u32(
        &mut changed_descriptor,
        24 + 368 + 4,
        function_id("C_VerifyInit") + 1,
    );
    assert!(!producer_pair_agrees(&begin, &changed_descriptor));

    let (begin, mut end) = producer_agreement_pair("C_CreateObject", |_, _| {});
    end[24 + 368 + 128 + 33] = p11scope_ebpf_common::object_wire::OBJECT_ATTR_LIST_UNINSPECTED;
    assert!(
        !producer_pair_agrees(&begin, &end),
        "requested lists are immutable"
    );
}

pub(crate) fn abandon_bytes(
    thread: u64,
    sequence: u64,
    reason: u32,
    image: (u64, u64),
) -> [u8; 64] {
    use p11scope_ebpf_common::object_journal::*;
    let mut bytes = [0u8; JOURNAL_ABANDON_BYTES];
    put_u16(&mut bytes, 0, JOURNAL_VERSION);
    put_u16(&mut bytes, 2, JOURNAL_ABANDON_BYTES as u16);
    bytes[4] = JOURNAL_KIND_ABANDON;
    put_u64(&mut bytes, 8, thread);
    put_u64(&mut bytes, 16, sequence);
    put_u64(&mut bytes, 24, invocation_pid(thread));
    put_u64(&mut bytes, 32, image.0);
    put_u64(&mut bytes, 40, image.1);
    put_u32(&mut bytes, 48, 11);
    put_u32(&mut bytes, 52, reason);
    put_u64(&mut bytes, 56, invocation_entry_ns(thread, sequence));
    bytes
}

/// One ordinary CALL corroborating `begin`: the same seven-word call
/// identity read from the BEGIN, returned after entry, completed
/// (non-pending) rv. Shared with H9 tests.
pub(crate) fn ordinary_for(begin: &[u8; 224], rv: u64) -> Event {
    let entry_ns = u64::from_le_bytes(begin[48..56].try_into().unwrap());
    Event {
        ts_ns: entry_ns + 100,
        duration_ns: 100,
        pid_tgid: u64::from_le_bytes(begin[24..32].try_into().unwrap()),
        session: u64::from_le_bytes(begin[80..88].try_into().unwrap()),
        slot_id: u64::from_le_bytes(begin[200..208].try_into().unwrap()),
        mechanism: u64::from_le_bytes(begin[112..120].try_into().unwrap()),
        flags: u64::from_le_bytes(begin[208..216].try_into().unwrap()),
        rv,
        slot: u32::from_le_bytes(begin[104..108].try_into().unwrap()),
        user_type: u32::from_le_bytes(begin[216..220].try_into().unwrap()),
        capture: u32::from_le_bytes(begin[120..124].try_into().unwrap()),
        event_type: p11scope_ebpf_common::event_type::CALL,
        image: ImageIdentity {
            task_cookie: u64::from_le_bytes(begin[32..40].try_into().unwrap()),
            exec_id: u64::from_le_bytes(begin[40..48].try_into().unwrap()),
        },
        root_affiliation: 0,
        ..Default::default()
    }
}

/// The H3 attestation fixture: a real pinned provider manifest, a real
/// prepared subset, a real routed instance id and real admission. The
/// journal key binding traverses actual Session/admission authority;
/// only the ring bytes and fault cell are scripted.
/// Functions the attestation fixture resolves in its provider
/// manifest: every modeled function journal tests stage needs an
/// admittable plan slot, since each staged call converts only
/// under its own H3 admission claim.
const ADMITTABLE_FUNCTIONS: [&str; 35] = [
    "C_CreateObject",
    "C_GetAttributeValue",
    "C_SignInit",
    "C_Sign",
    "C_VerifyInit",
    "C_Verify",
    "C_SignMessage",
    "C_DestroyObject",
    // H9 S1-matrix extensions, appended so the T3 indices above
    // (and their legacy offsets) never shift.
    "C_SignUpdate",
    "C_SignFinal",
    "C_OpenSession",
    "C_CloseSession",
    "C_SessionCancel",
    "C_MessageSignInit",
    "C_MessageSignFinal",
    // H9 key-role extension (dual-reference direct call).
    "C_WrapKey",
    // 6.07a lifecycle extensions, appended for the same reason.
    "C_Initialize",
    "C_CopyObject",
    "C_FindObjectsInit",
    "C_FindObjects",
    "C_FindObjectsFinal",
    "C_CloseAllSessions",
    "C_Finalize",
    // Packet 6.07c KEM extension, appended for the same reason.
    "C_EncapsulateKey",
    "C_DecapsulateKey",
    // Seal-bound metadata invalidation (cross-session writes),
    // appended for the same reason.
    "C_SetAttributeValue",
    // F16 residual: requested-only keygen templates reach the
    // joint scene, appended for the same reason.
    "C_GenerateKey",
    // Fix round 4: the keypair private-half twin drives a full
    // pair call through the joint scene, appended likewise.
    "C_GenerateKeyPair",
    // Fix round 5: the unwrap twin's full joint-scene call.
    "C_UnwrapKey",
    // Fix round 7: pure-read Access disposal twins and doom guards
    // (OperationImport, operation-feeding Access), appended likewise.
    "C_GetObjectSize",
    "C_SetOperationState",
    "C_DigestKey",
    // Quarantine-end: the session/logout twin, appended likewise.
    "C_Logout",
    // The nested-verify relay outer (3.2 verify-signature), likewise.
    "C_VerifySignatureInit",
    "C_VerifySignature",
];

/// v3-only functions, resolved on the 3.0 interface surface
/// (they ride no legacy table) at `start + 64 + stride`, clear of
/// the legacy `start + index` band.
const V3_ONLY_FUNCTIONS: [&str; 8] = [
    "C_SignMessage",
    "C_MessageSignInit",
    "C_MessageSignFinal",
    "C_SessionCancel",
    // Packet 6.07c KEM (v3.2 surface): appended so existing
    // strides (and their offsets) never shift.
    "C_EncapsulateKey",
    "C_DecapsulateKey",
    "C_VerifySignatureInit",
    "C_VerifySignature",
];

/// Genuine-bind identity answers: the cookie queries the bind
/// proof makes against the Detailed domain.
#[derive(Default)]
struct BindIdentity {
    answers: std::collections::HashMap<(u32, NativeDomainId), crate::attach::capture::CookieQuery>,
}

impl crate::discovery::native_binding::NativeIdentity<crate::process::PidPin> for BindIdentity {
    fn owner_image(&mut self, _pid: u32) -> Option<crate::discovery::native_binding::BoundImage> {
        None
    }

    fn query_cookie(
        &mut self,
        domain: NativeDomainId,
        pin: &crate::process::PidPin,
    ) -> crate::attach::capture::CookieQuery {
        self.answers
            .get(&(pin.pid(), domain))
            .cloned()
            .unwrap_or(crate::attach::capture::CookieQuery::NoCookie)
    }
}

std::thread_local! {
    static BIND_SIGHT_NS: std::cell::Cell<u64> = const { std::cell::Cell::new(1_005) };
}

fn bind_sight_clock() -> Option<u64> {
    BIND_SIGHT_NS.with(|clock| Some(clock.get()))
}
