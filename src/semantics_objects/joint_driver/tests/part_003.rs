    #[test]
    fn raw_quantum_refusal_codes_name_every_variant() {
        use super::RawQuantumRefusal;
        use crate::events::EventsCutRefusal;
        use crate::semantics_edge::resources::SemanticResourceRefusal;
        use crate::semantics_objects::journal::{BirthCutRefusal, FaultReadError, LedgerRefusal};
        let cases = [
            (RawQuantumRefusal::Capacity, "Capacity"),
            (RawQuantumRefusal::H0Active, "H0Active"),
            (RawQuantumRefusal::ForeignDescriptors, "ForeignDescriptors"),
            (RawQuantumRefusal::ForeignDrain, "ForeignDrain"),
            (RawQuantumRefusal::ForeignCapture, "ForeignCapture"),
            (RawQuantumRefusal::ForeignLedger, "ForeignLedger"),
            (RawQuantumRefusal::DrainUnbound, "DrainUnbound"),
            (RawQuantumRefusal::H0Undelivered, "H0Undelivered"),
            (RawQuantumRefusal::IdentityExhausted, "IdentityExhausted"),
            (RawQuantumRefusal::InvalidLimit, "InvalidLimit"),
            (
                RawQuantumRefusal::Resource(SemanticResourceRefusal {
                    limit_bytes: 0,
                    requested_bytes: 0,
                }),
                "Resource",
            ),
            (RawQuantumRefusal::Ledger(LedgerRefusal::Full), "Ledger"),
            (RawQuantumRefusal::Allocation, "Allocation"),
            (RawQuantumRefusal::Admission, "Admission"),
            (RawQuantumRefusal::StaleFrontier, "StaleFrontier"),
            (
                RawQuantumRefusal::DispositionMismatch,
                "DispositionMismatch",
            ),
            (RawQuantumRefusal::H3Undisposed, "H3Undisposed"),
            (RawQuantumRefusal::ClosureStale, "ClosureStale"),
            (RawQuantumRefusal::Stopped, "Stopped"),
            (RawQuantumRefusal::Cut(BirthCutRefusal::Gap), "Cut"),
            (
                RawQuantumRefusal::Cursor(EventsCutRefusal::Untracked),
                "Cursor",
            ),
            (
                RawQuantumRefusal::Fault(FaultReadError::Unreadable),
                "Fault",
            ),
        ];
        assert_eq!(cases.len(), 22);
        for (reason, code) in cases {
            assert_eq!(reason.code(), code);
        }
    }

    /// Collect one quantum over scripted records for the scheduling
    /// probes below. The probes read owned state only; the quantum
    /// never ingests or releases against the dropped setup ledger.
    fn collect_probe_quantum(records: Vec<Vec<u8>>) -> RawJointQuantum {
        let rows = publish_object_descriptors();
        let events = EventsDomain::test_standin(0x6e1);
        let retained = producers(&events);
        let pool = SemanticResourcePool::default();
        let mut adapter = resource_adapter(&pool);
        let fault = SteadyFault(Cell::new(None));
        let pending = std::rc::Rc::new(RefCell::new(
            records
                .into_iter()
                .collect::<std::collections::VecDeque<_>>(),
        ));
        let mut drain = EventDrain::over_domain(ArrivingRecords::new(&pending), events);
        RawJointQuantum::collect_with_adapter(
            &mut drain,
            &rows,
            64,
            &fault,
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap()
    }

    /// The open-START probe counts an owned modeled BEGIN with no
    /// END; a terminal, poisoned, NO_END, unmodeled or absent BEGIN
    /// does not hold the quantum.
    #[test]
    fn joint_pregrant_open_start_probes_invocation_state() {
        use crate::semantics_objects::journal::tests::{
            ENTRY_NS, begin_bytes, end_bytes_absent, function_id,
        };
        use p11scope_ebpf_common::object_journal::JOURNAL_BEGIN_NO_END;

        let open = begin_bytes(1, 1, function_id("C_SignInit"), 0);
        let quantum = collect_probe_quantum(vec![open.to_vec()]);
        assert!(quantum.has_open_affecting_start());

        let end = end_bytes_absent(&open, 0, ENTRY_NS + 100);
        let quantum = collect_probe_quantum(vec![open.to_vec(), end.to_vec()]);
        assert!(!quantum.has_open_affecting_start());

        let quantum = collect_probe_quantum(vec![open.to_vec(), open.to_vec()]);
        assert!(quantum.invocations[0].poisoned);
        assert!(!quantum.has_open_affecting_start());

        let no_end = begin_bytes(1, 2, function_id("C_SignInit"), JOURNAL_BEGIN_NO_END);
        let quantum = collect_probe_quantum(vec![no_end.to_vec()]);
        assert!(!quantum.has_open_affecting_start());

        let setup = begin_bytes(1, 3, function_id("C_GetFunctionList"), 0);
        let quantum = collect_probe_quantum(vec![setup.to_vec()]);
        assert!(!quantum.has_open_affecting_start());

        let quantum = collect_probe_quantum(vec![]);
        assert!(!quantum.has_open_affecting_start());
    }

    fn probe_slot(index: u32, semantics: SlotSemantics) -> crate::plan::Slot {
        crate::plan::Slot {
            index,
            descriptor_index: 0,
            object: crate::plan::TEST_PINNED_OBJECT,
            object_path: "/opt/p11.so".into(),
            file_offset: u64::from(index) * 0x10,
            names: vec![format!("probe-{index}")],
            aliased: false,
            semantics,
            semantic_authorized: true,
            semantic_ambiguous: false,
            fork_safe: false,
            module_ids: vec![crate::plan::ModuleId(0)],
        }
    }

    /// The count-only probe reads each H0 record's attach slot
    /// against the lane plan: all `COUNT_ONLY` holds, anything
    /// modeled, unresolvable or absent closes.
    #[test]
    fn joint_pregrant_count_only_probes_plan_semantics() {
        use crate::plan::AttachPlan;
        use crate::semantics_objects::journal::tests::{
            ENTRY_NS, begin_bytes, end_bytes_absent, function_id,
        };
        let modeled = crate::kinds::DESCRIPTORS[function_id("C_SignInit") as usize + 1];
        assert_ne!(modeled, SlotSemantics::COUNT_ONLY);
        let plan = AttachPlan::from_slots(vec![
            probe_slot(0, SlotSemantics::COUNT_ONLY),
            probe_slot(1, modeled),
        ]);
        let begin = begin_bytes(1, 1, function_id("C_SignInit"), 0);
        let end = end_bytes_absent(&begin, 0, ENTRY_NS + 100);
        let pair = || vec![begin.to_vec(), end.to_vec()];

        let mut quantum = collect_probe_quantum(pair());
        assert_eq!(quantum.ordinary.len(), 1);
        let _ = quantum.ordinary.pop();
        assert!(!quantum.h0_records_all_count_only(&plan));

        let mut quantum = collect_probe_quantum(pair());
        quantum.ordinary[0].base.event.slot = 0;
        assert!(quantum.h0_records_all_count_only(&plan));

        let mut quantum = collect_probe_quantum(pair());
        quantum.ordinary[0].base.event.slot = 1;
        assert!(!quantum.h0_records_all_count_only(&plan));

        let mut quantum = collect_probe_quantum(pair());
        quantum.ordinary[0].base.event.slot = 99;
        assert!(!quantum.h0_records_all_count_only(&plan));

        let other = begin_bytes(2, 1, function_id("C_SignInit"), 0);
        let other_end = end_bytes_absent(&other, 0, ENTRY_NS + 100);
        let mut quantum = collect_probe_quantum(vec![
            begin.to_vec(),
            end.to_vec(),
            other.to_vec(),
            other_end.to_vec(),
        ]);
        assert_eq!(quantum.ordinary.len(), 2);
        quantum.ordinary[0].base.event.slot = 0;
        quantum.ordinary[1].base.event.slot = 0;
        assert!(quantum.h0_records_all_count_only(&plan));
        quantum.ordinary[1].base.event.slot = 1;
        assert!(!quantum.h0_records_all_count_only(&plan));
    }

    /// The BEGIN-table bound reads full-or-refused: room stays open,
    /// a filled table or any refused record closes the extension.
    #[test]
    fn joint_pregrant_begin_table_bound_probes_full_and_refused() {
        use crate::semantics_objects::journal::tests::{begin_bytes, function_id};

        let quantum = collect_probe_quantum(vec![]);
        assert!(!quantum.begin_table_full_or_refused());

        let one = begin_bytes(1, 1, function_id("C_SignInit"), 0);
        let quantum = collect_probe_quantum(vec![one.to_vec()]);
        assert!(!quantum.begin_table_full_or_refused());

        let full: Vec<Vec<u8>> = (1..=64)
            .map(|thread| begin_bytes(thread, 1, function_id("C_SignInit"), 0).to_vec())
            .collect();
        let quantum = collect_probe_quantum(full);
        assert_eq!(quantum.invocations.len(), 64);
        assert!(quantum.begin_table_full_or_refused());

        let overflow: Vec<Vec<u8>> = (1..=65)
            .map(|thread| begin_bytes(thread, 1, function_id("C_SignInit"), 0).to_vec())
            .collect();
        let quantum = collect_probe_quantum(overflow);
        assert!(quantum.begin_table_full_or_refused());
    }

    fn ordinary_record(pid: u32, cookie: u64, exec: u64, slot: u32, ts: u64) -> DecodedEventRecord {
        use p11scope_ebpf_common::{Event, EventRecord, InstanceContinuity};
        DecodedEventRecord {
            base: EventRecord {
                event: Event {
                    pid_tgid: u64::from(pid) << 32,
                    ts_ns: ts,
                    slot,
                    image: ImageIdentity {
                        task_cookie: cookie,
                        exec_id: exec,
                    },
                    ..Event::default()
                },
                continuity: InstanceContinuity::default(),
            },
            object: None,
            joint_resource: None,
        }
    }

    /// The demand trigger lists each distinct (pid, image, slot) once,
    /// in first-seen order, with the earliest instant and the exact
    /// count: repeats fold to the minimum and add up, unticketed
    /// records prove no caller and are skipped, and another slot is
    /// another source.
    #[test]
    fn pending_call_sources_distinct_first_seen_skips_unticketed() {
        let mut quantum = collect_probe_quantum(vec![]);
        quantum.ordinary = vec![
            ordinary_record(50, 11, 1, 3, 200),
            ordinary_record(50, 11, 1, 3, 100),
            ordinary_record(51, 0, 0, 3, 50),
            ordinary_record(51, 12, 1, 3, 150),
            ordinary_record(50, 11, 1, 4, 120),
        ];
        assert_eq!(
            quantum.pending_call_sources(),
            vec![
                PendingCallSource {
                    pid: 50,
                    image: ImageIdentity {
                        task_cookie: 11,
                        exec_id: 1
                    },
                    slot: 3,
                    first_call_ns: 100,
                    calls: 2,
                },
                PendingCallSource {
                    pid: 51,
                    image: ImageIdentity {
                        task_cookie: 12,
                        exec_id: 1
                    },
                    slot: 3,
                    first_call_ns: 150,
                    calls: 1,
                },
                PendingCallSource {
                    pid: 50,
                    image: ImageIdentity {
                        task_cookie: 11,
                        exec_id: 1
                    },
                    slot: 4,
                    first_call_ns: 120,
                    calls: 1,
                },
            ]
        );
        assert!(
            collect_probe_quantum(vec![])
                .pending_call_sources()
                .is_empty()
        );
    }

    /// The demand trigger reads calls only: FORK and FORK_INTO_CGROUP
    /// records ride `ordinary` with slot 0 and ticketed images, and
    /// without the call filter each would intake as a demand source
    /// for slot 0. Mutation: drop the event-type check and the fork
    /// pids appear as sources.
    #[test]
    fn pending_call_sources_skips_non_call_records() {
        use p11scope_ebpf_common::event_type;
        fn forked(pid: u32, cookie: u64, kind: u32, ts: u64) -> crate::events::DecodedEventRecord {
            let mut record = ordinary_record(pid, cookie, 1, 0, ts);
            record.base.event.event_type = kind;
            record
        }
        let mut quantum = collect_probe_quantum(vec![]);
        quantum.ordinary = vec![
            forked(60, 21, event_type::FORK, 90),
            ordinary_record(50, 11, 1, 3, 100),
            forked(61, 22, event_type::FORK_INTO_CGROUP, 110),
            forked(50, 11, event_type::FORK, 120),
        ];
        assert_eq!(
            quantum.pending_call_sources(),
            vec![PendingCallSource {
                pid: 50,
                image: ImageIdentity {
                    task_cookie: 11,
                    exec_id: 1
                },
                slot: 3,
                first_call_ns: 100,
                calls: 1,
            }]
        );
    }

    /// Marks-report twin: a released-tainted disposition consumes
    /// its exact input without retaining an S1 subject, so it must
    /// report that it marked nothing — only the strict retained
    /// path commits a mark, so a marks counter fed by this report
    /// stays unchanged for released-tainted entries.
    #[test]
    fn released_tainted_disposition_reports_no_mark() {
        use crate::discovery::caller_registry::instance_input::{
            AdmittedInstanceCall, InstanceKey,
        };
        use crate::discovery::caller_registry::{CallerId, ModuleKey};
        use crate::discovery::instances::InstanceId;
        use crate::semantics_edge::SemanticCall;
        use p11scope_ebpf_common::ImageIdentity;

        fn scripted_input(caller: CallerId) -> AdmittedInstanceCall {
            AdmittedInstanceCall::scripted(
                InstanceKey::scripted(
                    NativeDomainId::mint(),
                    ImageIdentity {
                        task_cookie: 101,
                        exec_id: 1,
                    },
                    InstanceId::from_raw(1),
                    ModuleKey::Physical {
                        dev_major: 1,
                        dev_minor: 2,
                        ino: 3,
                        sha256: None,
                    },
                ),
                caller,
                1,
                SemanticCall {
                    function: "C_Initialize".into(),
                    ..SemanticCall::default()
                },
            )
        }

        let pool = SemanticResourcePool::default();
        let mut adapter = resource_adapter(&pool);
        let input = scripted_input(CallerId(7));
        let marked = S1OriginalDisposition {
            original: &input,
            adapter: &mut adapter,
            kind: S1OriginalKind::ReleasedTainted,
        }
        .consume_for(&input);
        assert_eq!(
            marked,
            Ok(false),
            "a released-tainted disposition reports that it marked nothing"
        );
        let other = scripted_input(CallerId(8));
        let refused = S1OriginalDisposition {
            original: &input,
            adapter: &mut adapter,
            kind: S1OriginalKind::ReleasedTainted,
        }
        .consume_for(&other);
        assert_eq!(
            refused,
            Err(RawQuantumRefusal::Admission),
            "the exact-input check still refuses a different admission"
        );
    }
