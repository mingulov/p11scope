#[cfg(not(feature = "inventory-only"))]
#[inline(always)]
fn p11_entry_impl<const TEMPLATE_MODE: u8, const ENTRY_ABI: u8, const JOURNAL: bool>(
    ctx: ProbeContext,
    completed: *mut CompletedEntry,
) -> u32 {
    // One attach-cookie read feeds both the slot and (below) the
    // nesting length-descriptor kind; no second helper call.
    let cookie = cookie_of(&ctx);
    let slot = cookie_slot(cookie);
    if slot >= MAX_SLOTS {
        return 0;
    }
    let Some(flags) = scope_flags() else {
        // H8-D birth marker: a watched call outside the scope dirties
        // the leader row, so a later exec cannot claim an uncaptured
        // prefix as born.
        #[cfg(any(p11scope_birth_marker, p11scope_journal_roots))]
        #[cfg(not(feature = "counter-broad"))]
        if JOURNAL || cfg!(p11scope_birth_marker) {
            unsafe {
                p11_instance_scope_gap();
            }
        }
        return 0;
    };
    let key = StartKey {
        pid_tgid: helpers::bpf_get_current_pid_tgid(),
        slot,
        _pad: 0,
    };
    let Some(actual_layout) = probe_layout(&ctx) else {
        // H8-D birth marker: a refused ABI is an uncaptured call.
        #[cfg(any(p11scope_birth_marker, p11scope_journal_roots))]
        #[cfg(not(feature = "counter-broad"))]
        if JOURNAL || cfg!(p11scope_birth_marker) {
            unsafe {
                p11_instance_scope_gap();
            }
        }
        let _ = start_remove_for::<JOURNAL>(&key, false, JOURNAL_REASON_ABI_REFUSED);
        bump_evidence(EVIDENCE_ABI_REFUSALS);
        return 0;
    };
    let layout = if ENTRY_ABI == ENTRY_ABI_LP64 {
        if !matches!(actual_layout, LinuxLayout::Lp64) {
            // H8-D birth marker: a refused ABI is an uncaptured call.
            #[cfg(any(p11scope_birth_marker, p11scope_journal_roots))]
            #[cfg(not(feature = "counter-broad"))]
            if JOURNAL || cfg!(p11scope_birth_marker) {
                unsafe {
                    p11_instance_scope_gap();
                }
            }
            let _ = start_remove_for::<JOURNAL>(&key, false, JOURNAL_REASON_ABI_REFUSED);
            bump_evidence(EVIDENCE_ABI_REFUSALS);
            return 0;
        }
        LinuxLayout::Lp64
    } else if ENTRY_ABI == ENTRY_ABI_ILP32 {
        if !matches!(actual_layout, LinuxLayout::Ilp32) {
            // H8-D birth marker: a refused ABI is an uncaptured call.
            #[cfg(any(p11scope_birth_marker, p11scope_journal_roots))]
            #[cfg(not(feature = "counter-broad"))]
            if JOURNAL || cfg!(p11scope_birth_marker) {
                unsafe {
                    p11_instance_scope_gap();
                }
            }
            let _ = start_remove_for::<JOURNAL>(&key, false, JOURNAL_REASON_ABI_REFUSED);
            bump_evidence(EVIDENCE_ABI_REFUSALS);
            return 0;
        }
        LinuxLayout::Ilp32
    } else {
        actual_layout
    };
    // In-place downgrade (A′): at most one switch read per call, and
    // only when the session armed narrowing at load. A set switch
    // narrows this call to count-only (effective descriptor 0)
    // although the link cookie still names the downgraded semantic
    // descriptor. Unarmed sessions skip the map read entirely: the
    // flags word is already in hand. Read once here, before the
    // nesting check: the stored kind must be the effective one, so
    // a switched inner contributes no kind evidence (its fold onto
    // the counted ancestor merges kind 0, a no-op). The observed bit
    // is stored in START below: the return resolves the stored
    // bit, never a re-read, so a flip between entry and return
    // cannot split the call.
    let count_only = flags & FLAG_COUNT_ONLY_ARMED != 0 && slot_count_only(slot);
    // Same-object nesting suppression (v081): a nested entry into
    // the same provider object is internal to the outer application
    // call, so it leaves before STATS/START/ring. Suppressed and
    // untracked outcomes count their own evidence cells, never
    // silently; unknown objects skip the check (exactly legacy).
    // Tail-jump wrappers (kryoptic exports) push tail-marked frames
    // whose cascade completes at the jump target's single return.
    // Switched, aggregate, and counter-flavor entries narrow to
    // descriptor 0 so the kind stored on the frame is effective.
    // Frames carry the invocation identity (the stack pointer the
    // return probe will observe), so a drained entry is consumed
    // only by its own invocation's return. An untracked tail-marked
    // entry (`TailGap`) counts but opens no START: nothing could
    // ever complete it, and an orphan START is what a later credit
    // at the same slot would consume.
    let object_cell = slot_object_cell(slot);
    let mut tail_gap = false;
    if object_cell & SLOT_OBJECT_ID_MASK != SLOT_OBJECT_UNKNOWN {
        let entry_descriptor = nesting_entry_descriptor(cookie_descriptor(cookie), count_only, flags);
        // Accounting (internal count, evidence cells) already happened
        // inside `nest_entry`; only the early returns stay here.
        match nest_entry(
            key.pid_tgid,
            slot,
            object_cell,
            entry_ret_sp(&ctx, layout),
            entry_descriptor,
        ) {
            // Length relay: a suppressed signature-length inner hands
            // its evidence to the counted outer's journal root (never
            // a count, never a START of its own).
            NestEntryAction::Suppress => {
                #[cfg(p11scope_journal_roots)]
                if JOURNAL
                    && p11scope_ebpf_common::evidence_table::length_relay_source(entry_descriptor)
                {
                    relay_token(completed, key.pid_tgid, object_cell, entry_descriptor, layout);
                }
                return 0;
            }
            NestEntryAction::TailGap => tail_gap = true,
            NestEntryAction::Count | NestEntryAction::Untracked => {}
        }
    }
    if let Some(stats) = STATS.get_ptr_mut(slot) {
        // SAFETY: a live per-CPU cell; only the field address is taken. The
        // add is atomic because a preempting program can share this CPU.
        counter_add(unsafe { core::ptr::addr_of_mut!((*stats).entered) }, 1);
    }
    if tail_gap {
        // H8-D birth marker: the call is counted but uncaptured.
        #[cfg(any(p11scope_birth_marker, p11scope_journal_roots))]
        #[cfg(not(feature = "counter-broad"))]
        if JOURNAL || cfg!(p11scope_birth_marker) {
            unsafe {
                p11_instance_scope_gap();
            }
        }
        return 0;
    }
    if cfg!(feature = "counter-broad") || flags & FLAG_POLICY_AGGREGATE != 0 {
        record_aggregate_start(&key);
        return 0;
    }
    // One original entry timestamp: the native constructor binds this same
    // value to START and its side row, and S1 return duration uses it unchanged.
    let mut seed = CallStartSeed {
        ts_ns: unsafe { helpers::bpf_ktime_get_ns() },
        image: ImageIdentity::default(),
        object_required: 0,
    };
    if unsafe { p11_link_current_identity(&mut seed.image) } != 1 || seed.image.task_cookie == 0 {
        // H8-D birth marker: a call lost to identity failure is an
        // uncaptured call, so it dirties the leader row.
        #[cfg(any(p11scope_birth_marker, p11scope_journal_roots))]
        #[cfg(not(feature = "counter-broad"))]
        if JOURNAL || cfg!(p11scope_birth_marker) {
            unsafe {
                p11_instance_scope_gap();
            }
        }
        let _ = start_remove_for::<JOURNAL>(&key, false, JOURNAL_REASON_IDENTITY_REFUSED);
        bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES);
        return 0;
    }
    // Task 3 Stage A: the call's private probed address and entry stamp,
    // recorded natively under its START key (its own frame: this frame does
    // not grow). A failure leaves no entry, which the return half reports as
    // an invalid, never-joining stamp. An entry orphaned by a later refusal
    // is overwritten by the key's next call or reclaimed by the LRU.
    let _ = unsafe {
        p11_instance_entry(
            &key,
            entry_ip(&ctx, layout),
            seed.image.task_cookie,
            seed.image.exec_id,
        )
    };
    // `count_only` was read once above, before the nesting check.
    if flags & FLAG_POLICY_ALLOWLISTED != 0 {
        seed.object_required = if count_only {
            0
        } else {
            object_marker_for(cookie_of(&ctx))
        };
    }
    // The final immutable seed is bound before native side allocation. No
    // pointer escapes a failed transaction; its native cleanup owns rollback.
    let start_pointer = unsafe { p11_owner_start_begin(&key, &seed) };
    if start_pointer.is_null() {
        // H8-D birth marker: a call lost to START refusal is an
        // uncaptured call, so it dirties the leader row.
        #[cfg(any(p11scope_birth_marker, p11scope_journal_roots))]
        #[cfg(not(feature = "counter-broad"))]
        if JOURNAL || cfg!(p11scope_birth_marker) {
            unsafe {
                p11_instance_scope_gap();
            }
        }
        bump_evidence(EVIDENCE_START_INSERT_FAILURES);
        return 0;
    }
    // SAFETY: this task owns the new map row. This projection ends before
    // native custody queries/removal can read the same row through an alias.
    let start = unsafe { &mut *start_pointer };
    start.session = SESSION_NONE;
    start.mechanism = MECH_NONE;
    start.user_type = LoginUserType::NONE;
    start.shape = shape::NONE;
    start.capture =
        capture::MECHANISM_NONE | capture::OUTPUT_NONE | capture::switched_flag(count_only);
    start.target_function = FUNCTION_NONE;

    // Materialized late on purpose: its fields stay out of entry's live set
    // across the marker call above. The descriptor table is frozen, so this
    // reads the same row it would have read earlier. A set count-only
    // switch narrows the call to COUNT_ONLY (no argument reads below).
    let semantics = if count_only {
        SlotSemantics::COUNT_ONLY
    } else {
        semantics_of(&ctx)
    };
    if let Some(value) = capture_scalar(&ctx, semantics.session_arg, layout, start) {
        start.session = value;
    }
    if let Some(value) = capture_scalar(&ctx, semantics.slot_arg, layout, start) {
        start.slot_id = value;
    }
    if let Some(value) = capture_scalar(&ctx, semantics.flags_arg, layout, start) {
        start.flags = value;
        if semantics.lifecycle == lifecycle::OPEN_SESSION && value & 0x8 != 0 {
            start.capture |= capture::ASYNC_SESSION;
        }
    }
    if let Some(value) = capture_scalar(&ctx, semantics.user_type_arg, layout, start) {
        start.user_type = LoginUserType::from_word(value);
    }

    if semantics.mechanism_arg != ARG_NONE {
        match capture_scalar(&ctx, semantics.mechanism_arg, layout, start) {
            None => {
                start.capture =
                    (start.capture & !capture::MECHANISM_MASK) | capture::MECHANISM_UNREADABLE;
            }
            Some(0) => {
                start.capture =
                    (start.capture & !capture::MECHANISM_MASK) | capture::MECHANISM_NULL;
            }
            Some(pointer) => {
                start.mechanism_ptr = pointer;
                #[cfg(feature = "unsafe-unvalidated-metadata")]
                if flags & FLAG_POLICY_UNSAFE_UNVALIDATED_METADATA != 0 {
                    match read_word(pointer, layout) {
                        Ok(mechanism) => {
                            start.mechanism = mechanism;
                            start.capture = (start.capture & !capture::MECHANISM_MASK)
                                | capture::MECHANISM_VALUE;
                            let parameter_shape = unsafe { MECH_SHAPE.get(&mechanism) }
                                .copied()
                                .unwrap_or(shape::NONE);
                            // Unsafe diagnostic entry publishes any
                            // readable id (the allowlisted return gate
                            // is off in this policy): flag membership
                            // misses like the return path does. A
                            // second lookup — the statement above is
                            // pinned by the decode-params source
                            // contract. Unsafe builds never carry the
                            // journal object, so no BEGIN can carry
                            // this bit.
                            if unsafe { MECH_SHAPE.get(&mechanism) }.is_none() {
                                start.capture |= capture::MECHANISM_UNREGISTERED;
                            }
                            if parameter_shape != shape::NONE {
                                // Project the narrow output from the whole
                                // CallStart pointer. No additional stack object
                                // is introduced, and the global helper's BTF
                                // contract covers only p0/p1/p2.
                                let output = unsafe {
                                    (start as *mut CallStart)
                                        .cast::<u8>()
                                        .add(core::mem::offset_of!(CallStart, p0))
                                        .cast::<ParamsOutput>()
                                };
                                let decoded_shape = unsafe {
                                    p11_decode_params(
                                        pointer,
                                        parameter_shape,
                                        layout.word_bytes() as u32,
                                        output,
                                    )
                                };
                                match decoded_shape {
                                    shape::RSA_PKCS_PSS | shape::GCM_V220 | shape::GCM_V240 => {
                                        start.shape = decoded_shape;
                                    }
                                    shape::NONE => {}
                                    _ => capture_failure(start),
                                }
                            }
                        }
                        Err(_) => {
                            start.capture = (start.capture & !capture::MECHANISM_MASK)
                                | capture::MECHANISM_UNREADABLE;
                            capture_failure(start);
                        }
                    }
                }
            }
        }
    }

    if semantics.output_arg != ARG_NONE {
        match capture_scalar(&ctx, semantics.output_arg, layout, start) {
            None => {
                start.capture =
                    (start.capture & !capture::OUTPUT_MASK) | capture::OUTPUT_UNREADABLE;
            }
            Some(pointer) => {
                start.capture = (start.capture & !capture::OUTPUT_MASK)
                    | if pointer == 0 {
                        capture::OUTPUT_NULL
                    } else {
                        capture::OUTPUT_NON_NULL
                    };
                if semantics.lifecycle == lifecycle::OPEN_SESSION {
                    start.out_ptr = pointer;
                }
            }
        }
    }

    #[cfg(feature = "unsafe-unvalidated-metadata")]
    if flags & FLAG_POLICY_UNSAFE_UNVALIDATED_METADATA != 0 && TEMPLATE_MODE != 0 {
        if semantics.template0_arg != ARG_NONE {
            // Keep the reads nested. Holding two Option payloads across the
            // second helper call makes LLVM spill an uninitialized `None`
            // payload, which the BPF verifier rejects even though Rust would
            // test both discriminants before use.
            if let Some(template) = capture_scalar(&ctx, semantics.template0_arg, layout, start) {
                if let Some(count) =
                    capture_scalar(&ctx, semantics.template_count0_arg, layout, start)
                {
                    if TEMPLATE_MODE == 2 {
                        walk_template::<true, false>(template, count, layout, start);
                    } else {
                        walk_template::<false, false>(template, count, layout, start);
                    }
                }
            }
        }
    }
    if TEMPLATE_MODE == 0 && semantics.async_name_arg != ARG_NONE {
        if let Some(pointer) = capture_scalar(&ctx, semantics.async_name_arg, layout, start) {
            capture_async_target(pointer, start);
        }
        match semantics.lifecycle {
            lifecycle::ASYNC_JOIN => {
                if let Some(value) = capture_scalar(&ctx, semantics.async_value_arg, layout, start)
                {
                    start.async_value = value;
                } else {
                    // The id argument could not be read (capture_scalar
                    // already counted the failure): mark the value
                    // unreadable so no join runs on the default id.
                    start.capture |= capture::ASYNC_VALUE_UNREADABLE;
                }
            }
            lifecycle::ASYNC_GET_ID => {
                if let Some(pointer) =
                    capture_scalar(&ctx, semantics.async_value_arg, layout, start)
                {
                    start.out_ptr = pointer;
                }
            }
            _ => {}
        }
    }

    let object_required = start.object_required;
    let entry_capture = start.capture;
    // No mutable START projection remains live beyond this point. Native
    // queries below re-read the same immutable binding, then may remove it.
    if object_required != 0 {
        // Record the entry ABI on the subordinate row through the query
        // row: return requires it unset or equal to the return layout. The
        // marker is descriptor-plus-one by construction, so the query
        // descriptor derives from it without another cookie read. A
        // missing row here contradicts the just-committed transaction, so
        // abandon the invocation loudly instead of running half-bound.
        let recorded = object_record_entry_abi(&key, (object_required - 1) as u32, layout);
        if !recorded {
            let _ = start_remove_for::<JOURNAL>(&key, true, JOURNAL_REASON_INSERT_FAILED);
            unsafe { p11_object_fault() };
            bump_evidence(EVIDENCE_START_INSERT_FAILURES);
            return 0;
        }
        // H7 adapters tail: entry-fill after the ABI record.
        let cancel_semantics = if count_only {
            SlotSemantics::COUNT_ONLY
        } else {
            semantics_of(&ctx)
        };
        let null_cancel = cancel_semantics.semantic_flags & semantic_flags::NULL_MECHANISM_CANCEL
            != 0
            && entry_capture & capture::MECHANISM_MASK == capture::MECHANISM_NULL;
        let fill_side =
            unsafe { p11_object_side_get(&key, (object_required - 1) as u32, 0).as_mut() };
        if !object_fill_entry(&ctx, fill_side, layout, null_cancel) {
            let _ = start_remove_for::<JOURNAL>(&key, true, JOURNAL_REASON_INSERT_FAILED);
            unsafe { p11_object_fault() };
            bump_evidence(EVIDENCE_START_INSERT_FAILURES);
            return 0;
        }
        let derive_side =
            unsafe { p11_object_side_get(&key, (object_required - 1) as u32, 0).as_mut() };
        if !object_entry_derive(&ctx, derive_side, layout) {
            let _ = start_remove_for::<JOURNAL>(&key, true, JOURNAL_REASON_INSERT_FAILED);
            unsafe { p11_object_fault() };
            bump_evidence(EVIDENCE_START_INSERT_FAILURES);
            return 0;
        }
        let results_side =
            unsafe { p11_object_side_get(&key, (object_required - 1) as u32, 0).as_mut() };
        if !object_entry_results(&ctx, results_side, layout) {
            let _ = start_remove_for::<JOURNAL>(&key, true, JOURNAL_REASON_INSERT_FAILED);
            unsafe { p11_object_fault() };
            bump_evidence(EVIDENCE_START_INSERT_FAILURES);
            return 0;
        }
        let kem_side =
            unsafe { p11_object_side_get(&key, (object_required - 1) as u32, 0).as_mut() };
        if !object_entry_kem(&ctx, kem_side, layout, entry_capture, null_cancel) {
            let _ = start_remove_for::<JOURNAL>(&key, true, JOURNAL_REASON_INSERT_FAILED);
            unsafe { p11_object_fault() };
            bump_evidence(EVIDENCE_START_INSERT_FAILURES);
            return 0;
        }
        let find_side =
            unsafe { p11_object_side_get(&key, (object_required - 1) as u32, 0).as_mut() };
        if !object_entry_find(&ctx, find_side, layout) {
            let _ = start_remove_for::<JOURNAL>(&key, true, JOURNAL_REASON_INSERT_FAILED);
            unsafe { p11_object_fault() };
            bump_evidence(EVIDENCE_START_INSERT_FAILURES);
            return 0;
        }
        let attributes_side =
            unsafe { p11_object_side_get(&key, (object_required - 1) as u32, 0).as_mut() };
        if !object_entry_attributes(&ctx, attributes_side, layout) {
            let _ = start_remove_for::<JOURNAL>(&key, true, JOURNAL_REASON_INSERT_FAILED);
            unsafe { p11_object_fault() };
            bump_evidence(EVIDENCE_START_INSERT_FAILURES);
            return 0;
        }
    }
    #[cfg(p11scope_journal_roots)]
    if JOURNAL {
        // Only the fully successful construction reaches this write. Failed
        // entry arms leave the root's initialized NONE token untouched.
        unsafe {
            // Write directly into the caller's token: an aggregate copy can
            // materialize a second token in this tightly bounded frame.
            core::ptr::addr_of_mut!((*completed).key.pid_tgid).write(key.pid_tgid);
            core::ptr::addr_of_mut!((*completed).key.slot).write(key.slot);
            core::ptr::addr_of_mut!((*completed).key._pad).write(0);
            // The token carries the cookie descriptor unchanged plus
            // the switch bit: the journal root needs the downgraded
            // cookie for its class lookup, and a narrowed 0 here
            // would be indistinguishable from a planned descriptor 0.
            core::ptr::addr_of_mut!((*completed).descriptor)
                .write(cookie_descriptor(cookie_of(&ctx)));
            core::ptr::addr_of_mut!((*completed).layout).write(match layout {
                LinuxLayout::Lp64 => 1,
                LinuxLayout::Ilp32 => 2,
            });
            // Branch-shaped, not u8::from: the descriptor-source
            // proof correlates this store through the count_only
            // branch, and a branchless select hangs its
            // flipped-polarity control.
            if count_only {
                core::ptr::addr_of_mut!((*completed).switched).write(1);
            } else {
                core::ptr::addr_of_mut!((*completed).switched).write(0);
            }
            core::ptr::addr_of_mut!((*completed).reserved).write(0);
            core::ptr::addr_of_mut!((*completed).completed).write(1);
        }
    }
    let _ = completed;
    #[cfg(feature = "unsafe-unvalidated-metadata")]
    if TEMPLATE_MODE == 3 {
        // Success never returns. Failure leaves template0 as usable partial
        // evidence and is independently disclosed below.
        unsafe { PAIR_CALLS.tail_call(&ctx, PAIR_CALLS_SECOND_SLOT) };
        bump_evidence(EVIDENCE_TEMPLATE_TAIL_FAILURES);
    }
    0
}
