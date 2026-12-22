#[cfg(not(feature = "inventory-only"))]
trait ReturnPayload: Sized + 'static {
    /// Whether this record carries the 16-byte length trailer past
    /// the 608-byte payload (the 648 END+length form, spec §8.3).
    const LENGTH: bool;
    unsafe fn payload(record: *mut Self) -> *mut ObjectEventRecord;
}

#[cfg(not(feature = "inventory-only"))]
impl ReturnPayload for ObjectEventRecord {
    const LENGTH: bool = false;
    #[inline(always)]
    unsafe fn payload(record: *mut Self) -> *mut ObjectEventRecord {
        record
    }
}

#[cfg(not(feature = "inventory-only"))]
#[inline(never)]
fn object_return_ordinary(
    ctx: RetProbeContext,
    key: &StartKey,
    start: *const CallStart,
    flags: u64,
    layout: LinuxLayout,
) -> u32 {
    let ctx = &ctx;
    let key = *key;
    // Slice D activation: query the validated side row and require
    // ready phase, attached-descriptor and retained-ABI agreement.
    // The drain retire moves after emission below: the side row must
    // stay alive while the 608-byte record is reserved and filled.
    // Query plus retire stays the drain (a monolithic native drain
    // nests too deep for return's 512-byte call-chain budget; see
    // object_producer_compiled_frames_are_bounded). Any failure
    // discards the record: no ring reservation, no facts.
    let layout_code = match layout {
        LinuxLayout::Lp64 => u32::from(OBJECT_LAYOUT_LP64),
        LinuxLayout::Ilp32 => u32::from(OBJECT_LAYOUT_ILP32),
    };
    let descriptor = cookie_descriptor(cookie_of(ctx));
    let ready = unsafe { p11_object_side_get(&key, descriptor, 1).as_ref() };
    if ready.is_none() {
        // H7-E2: every refusal retires identifiable owned state
        // through the checked removal before returning; the fault
        // below fires whether or not the retire settles.
        let _ = owned_start_remove(&key, true);
        unsafe { p11_object_fault() };
        bump_evidence(EVIDENCE_UNMATCHED_RETURNS);
        return 0;
    }
    let side = unsafe { p11_object_side_get(&key, descriptor, 0).as_ref() };
    let agreed = side.is_some_and(|row| {
        row.descriptor_index == descriptor
            && (row.layout == 0 || u32::from(row.layout) == layout_code)
    });
    if !agreed {
        // H7-E2: retire before returning, as on every refusal arm.
        let _ = owned_start_remove(&key, true);
        unsafe { p11_object_fault() };
        bump_evidence(EVIDENCE_UNMATCHED_RETURNS);
        return 0;
    }
    let accounting = account_return(ctx, key.slot, unsafe { (*start).ts_ns }, layout);
    if flags & FLAG_POLICY_AGGREGATE != 0 {
        if owned_start_remove(&key, true).is_err() {
            unsafe { p11_object_fault() };
            bump_evidence(EVIDENCE_UNMATCHED_RETURNS);
        }
        return 0;
    }
    let mut image = ImageIdentity::default();
    if unsafe { p11_link_current_identity(&mut image) } != 1
        || !image_pair_matches(unsafe { (*start).image }, image)
    {
        let _ = owned_start_remove(&key, true);
        unsafe { p11_object_fault() };
        bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES);
        return 0;
    }
    // This short immutable borrow ends before reservation/native continuity
    // or side-row helpers. All retained START reads finish before removal.
    let facts = unsafe { capture_return_facts::<false>(ctx, &*start, flags, layout, accounting) };
    // Slice D emission: reserve the complete 608-byte record BEFORE
    // any result/attribute read. Reservation failure performs no new
    // reads: disclose loss, clean ownership, keep the aggregate
    // return/RV accounting recorded above, and return.
    let descriptor = cookie_descriptor(cookie_of(ctx));
    let rv = accounting.rv;
    let Some(mut entry) = EVENTS.reserve::<ObjectEventRecord>(0) else {
        // The fault below already refuses births; gap only when the
        // START removal settles. The gap runs here in place; the root
        // stays a plain tail dispatch for the 6.1/5.15 verifiers.
        let failed = owned_start_remove(&key, true).is_err();
        if failed {
            unsafe { p11_object_fault() };
        }
        bump_evidence(EVIDENCE_RING_LOSS);
        // H8-D birth marker: a ring-loss return whose START removal
        // settled loses the completion, so it gaps here in place.
        #[cfg(p11scope_birth_marker)]
        #[cfg(not(feature = "counter-broad"))]
        if !failed {
            unsafe {
                p11_instance_scope_gap();
            }
        }
        return 0;
    };
    // H7-E1: populate in place under ownership with the base event
    // and its continuity landing in the reserved record FIRST, then
    // the join gate before any object result read, then (with the S1
    // return-time mechanism evidence the return body just captured)
    // the result fills and tail sections. A refused join preserves only
    // the ordinary base. A found continuity entry is not a join: only the full
    // stamp predicate authorizes result/Find/attribute reads.
    let raw = entry.as_mut_ptr();
    unsafe {
        fill_call_event(
            core::ptr::addr_of_mut!((*raw).base.event),
            &*start,
            key.slot,
            &facts,
        );
        let _ = p11_instance_return(&key, core::ptr::addr_of_mut!((*raw).base.continuity));
    }
    let joined = unsafe { continuity_joins(&(*raw).base.continuity) };
    if !joined {
        // Decide accounting before the discard below invalidates `raw`:
        // both reads are pure (reservation bytes, coverage cell).
        let bump = join_refusal_bump(
            unsafe { &(*raw).base.continuity },
            unsafe { p11_instance_coverage_cell() },
        );
        let outcome = preserve_refused_base(
            || owned_start_remove(&key, true).is_ok(),
            || unsafe { p11_object_fault() },
            // SAFETY: fill_call_event and p11_instance_return initialized
            // every byte of this 368-byte base while the reservation was
            // owned. Copy it before discard; the unfilled object tail is
            // never read, and the original failing stamps remain unchanged.
            || {
                let ok = EVENTS.output::<EventRecord>(unsafe { &(*raw).base }, 0).is_ok();
                if ok {
                    bump_produced(PRODUCED_EVENTS);
                }
                ok
            },
        );
        entry.discard(0);
        if outcome == RefusedBaseOutcome::OutputFailed {
            bump_evidence(EVIDENCE_RING_LOSS);
        }
        // Retired starts are matched (their base was emitted above):
        // only a failed retirement is a return without a recorded
        // start. The coverage gate silences retired joins when
        // continuity was never active; a failed retirement still
        // reports unmatched on every coverage state.
        let (unmatched, semantic) = refused_join_accounting(outcome, bump);
        if unmatched {
            bump_evidence(EVIDENCE_UNMATCHED_RETURNS);
        }
        if semantic {
            bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES);
        }
        return 0;
    }
    let tail = unsafe { core::ptr::addr_of_mut!((*raw).object) };
    let ready = unsafe { p11_object_side_get(&key, descriptor, 1).as_mut() };
    let filled = object_fill_return(
        ready,
        rv,
        facts.capture_flags & capture::MECHANISM_MASK,
        facts.mechanism,
        encode_return_gate(layout, joined),
    );
    // Each emission level re-queries its side row like the entry
    // adapters: the helpers stay leaf-flat (no nested native query)
    // and their measured frames count in the complete 512-byte chain.
    let tail_side = unsafe { p11_object_side_get(&key, descriptor, 0).as_ref() };
    let tailed = filled && object_tail_fill(tail, tail_side, descriptor);
    let find_side = unsafe { p11_object_side_get(&key, descriptor, 0).as_ref() };
    let get_side = unsafe { p11_object_side_get(&key, descriptor, 0).as_ref() };
    let emitted = tailed
        && object_emit_find(
            tail,
            find_side,
            descriptor,
            rv,
            encode_return_gate(layout, joined),
        )
        && object_emit_get_attributes(
            tail,
            get_side,
            descriptor,
            rv,
            encode_return_gate(layout, joined),
        );
    // Submit the completed ring record only after successful
    // removal; otherwise discard it and fault. H7-E2: the shared
    // cleanup decision evaluates the retirement independently of
    // emission success, so a failed fill/emission still retires owned
    // state and no read runs after either failure.
    let outcome = emission_finalize(emitted, || owned_start_remove(&key, true).is_ok());
    if !outcome.submitted {
        unsafe { p11_object_fault() };
        entry.discard(0);
        bump_evidence(EVIDENCE_UNMATCHED_RETURNS);
        return 0;
    }
    entry.submit(0);
    bump_produced(PRODUCED_EVENTS);
    0
}

#[cfg(not(feature = "inventory-only"))]
#[inline(never)]
fn object_return<const JOURNAL: bool, Record: ReturnPayload>(
    ctx: RetProbeContext,
    key: &StartKey,
    start: *const CallStart,
    flags: u64,
    layout: LinuxLayout,
) -> u32 {
    let ctx = &ctx;
    let key = *key;
    // Slice D activation: query the validated side row and require
    // ready phase, attached-descriptor and retained-ABI agreement.
    // The drain retire moves after emission below: the side row must
    // stay alive while the 608-byte record is reserved and filled.
    // Query plus retire stays the drain (a monolithic native drain
    // nests too deep for return's 512-byte call-chain budget; see
    // object_producer_compiled_frames_are_bounded). Any failure
    // discards the record: no ring reservation, no facts.
    let layout_code = match layout {
        LinuxLayout::Lp64 => u32::from(OBJECT_LAYOUT_LP64),
        LinuxLayout::Ilp32 => u32::from(OBJECT_LAYOUT_ILP32),
    };
    let descriptor = cookie_descriptor(cookie_of(ctx));
    let ready = unsafe { p11_object_side_get(&key, descriptor, 1).as_ref() };
    if ready.is_none() {
        // H7-E2: every refusal retires identifiable owned state
        // through the checked removal before returning; the fault
        // below fires whether or not the retire settles.
        let _ = start_remove_for::<JOURNAL>(&key, true, JOURNAL_REASON_SYNC_RETURN_RESULT_LOST);
        unsafe { p11_object_fault() };
        bump_evidence(EVIDENCE_UNMATCHED_RETURNS);
        if Record::LENGTH {
            length_return_abandon(&key);
        }
        return 0;
    }
    let side = unsafe { p11_object_side_get(&key, descriptor, 0).as_ref() };
    let agreed = side.is_some_and(|row| {
        row.descriptor_index == descriptor
            && (row.layout == 0 || u32::from(row.layout) == layout_code)
    });
    if !agreed {
        // H7-E2: retire before returning, as on every refusal arm.
        let _ = start_remove_for::<JOURNAL>(&key, true, JOURNAL_REASON_ABI_REFUSED);
        unsafe { p11_object_fault() };
        bump_evidence(EVIDENCE_UNMATCHED_RETURNS);
        if Record::LENGTH {
            length_return_abandon(&key);
        }
        return 0;
    }
    // Finish the accounting/facts storage lifetime before deep object
    // readers. Only the owned reservation and three return scalars leave
    // this block; no duplicate aggregate survives into attribute capture.
    let (mut entry, rv, mechanism, capture_flags) = {
        let accounting = account_return(ctx, key.slot, unsafe { (*start).ts_ns }, layout);
        if flags & FLAG_POLICY_AGGREGATE != 0 {
            if start_remove_for::<JOURNAL>(&key, true, JOURNAL_REASON_SYNC_RETURN_RESULT_LOST)
                .is_err()
            {
                unsafe { p11_object_fault() };
                bump_evidence(EVIDENCE_UNMATCHED_RETURNS);
            }
            if Record::LENGTH {
                length_return_abandon(&key);
            }
            return 0;
        }
        let mut image = ImageIdentity::default();
        if unsafe { p11_link_current_identity(&mut image) } != 1
            || !image_pair_matches(unsafe { (*start).image }, image)
        {
            let _ = start_remove_for::<JOURNAL>(&key, true, JOURNAL_REASON_IDENTITY_REFUSED);
            unsafe { p11_object_fault() };
            bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES);
            if Record::LENGTH {
                length_return_abandon(&key);
            }
            return 0;
        }
        // This short immutable borrow ends before reservation/native continuity
        // or side-row helpers. All retained START reads finish before removal.
        let facts =
            unsafe { capture_return_facts::<JOURNAL>(ctx, &*start, flags, layout, accounting) };
        // Slice D emission: reserve the complete 608-byte record BEFORE
        // any result/attribute read. Reservation failure performs no new
        // reads: disclose loss, clean ownership, keep the aggregate
        // return/RV accounting recorded above, and return.
        let Some(mut entry) = EVENTS.reserve::<Record>(0) else {
            // The fault below already refuses births; gap only when the
            // START removal settles. The gap runs here in place; the root
            // stays a plain tail dispatch for the 6.1/5.15 verifiers.
            let failed =
                start_remove_for::<JOURNAL>(&key, true, JOURNAL_REASON_SYNC_RETURN_RESULT_LOST)
                    .is_err();
            if failed {
                unsafe { p11_object_fault() };
            }
            bump_evidence(EVIDENCE_RING_LOSS);
            // H8-D birth marker: a ring-loss return whose START removal
            // settled loses the completion, so it gaps here in place.
            #[cfg(any(p11scope_birth_marker, p11scope_journal_roots))]
            #[cfg(not(feature = "counter-broad"))]
            if !failed && (JOURNAL || cfg!(p11scope_birth_marker)) {
                unsafe {
                    p11_instance_scope_gap();
                }
            }
            if Record::LENGTH {
                length_return_abandon(&key);
            }
            return 0;
        };
        // H7-E1: populate in place under ownership with the base event
        // and its continuity landing in the reserved record FIRST, then
        // the join gate before any object result read, then (with the S1
        // return-time mechanism evidence the return body just captured)
        // the result fills and tail sections. A refused join preserves only
        // the ordinary base. A found continuity entry is not a join: only the full
        // stamp predicate authorizes result/Find/attribute reads.
        let reservation = entry.as_mut_ptr();
        let raw = unsafe { Record::payload(reservation) };
        unsafe {
            fill_call_event(
                core::ptr::addr_of_mut!((*raw).base.event),
                &*start,
                key.slot,
                &facts,
            );
            #[cfg(p11scope_journal_roots)]
            if JOURNAL {
                journal_roots::program::route(core::ptr::addr_of_mut!((*raw).base.event));
            }
            let _ = p11_instance_return(&key, core::ptr::addr_of_mut!((*raw).base.continuity));
        }
        if Record::LENGTH {
            // Sync START rows leave target_function FUNCTION_NONE, but
            // the trailer validator matches the kind against the
            // function-addressed evidence row: stamp the
            // cookie-derived ordinal so the 648 decodes. The root's
            // length dispatch guarantees a valid length descriptor
            // (misrouted and narrowed endpoints degrade to the base
            // flow before this runs), so descriptor - 1 is in range.
            // `descriptor` is the validated cookie descriptor from the
            // side-row agreement above.
            unsafe {
                core::ptr::addr_of_mut!((*raw).base.event.target_function).write(descriptor - 1);
            }
        }
        (entry, accounting.rv, facts.mechanism, facts.capture_flags)
    };
    let reservation = entry.as_mut_ptr();
    let raw = unsafe { Record::payload(reservation) };
    let joined = unsafe { continuity_joins(&(*raw).base.continuity) };
    if !joined {
        // Decide accounting before the discard below invalidates `raw`:
        // both reads are pure (reservation bytes, coverage cell).
        let bump = join_refusal_bump(
            unsafe { &(*raw).base.continuity },
            unsafe { p11_instance_coverage_cell() },
        );
        let outcome = preserve_refused_base(
            || start_remove_for::<JOURNAL>(&key, true, JOURNAL_REASON_IDENTITY_REFUSED).is_ok(),
            || unsafe { p11_object_fault() },
            // SAFETY: fill_call_event and p11_instance_return initialized
            // every byte of this 368-byte base while the reservation was
            // owned. Copy it before discard; the unfilled object tail is
            // never read, and the original failing stamps remain unchanged.
            || {
                let ok = EVENTS.output::<EventRecord>(unsafe { &(*raw).base }, 0).is_ok();
                if ok {
                    bump_produced(PRODUCED_EVENTS);
                }
                ok
            },
        );
        entry.discard(0);
        if outcome == RefusedBaseOutcome::OutputFailed {
            bump_evidence(EVIDENCE_RING_LOSS);
        }
        #[cfg(p11scope_journal_roots)]
        if JOURNAL {
            journal_roots::program::gap();
        }
        // Retired starts are matched (their base was emitted above):
        // only a failed retirement is a return without a recorded
        // start. The coverage gate silences retired joins when
        // continuity was never active; a failed retirement still
        // reports unmatched on every coverage state.
        let (unmatched, semantic) = refused_join_accounting(outcome, bump);
        if unmatched {
            bump_evidence(EVIDENCE_UNMATCHED_RETURNS);
        }
        if semantic {
            bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES);
        }
        if Record::LENGTH {
            length_return_abandon(&key);
        }
        return 0;
    }
    let tail = unsafe { core::ptr::addr_of_mut!((*raw).object) };
    let ready = unsafe { p11_object_side_get(&key, descriptor, 1).as_mut() };
    let filled = object_fill_return(
        ready,
        rv,
        capture_flags & capture::MECHANISM_MASK,
        mechanism,
        encode_return_gate(layout, joined),
    );
    // Each emission level re-queries its side row like the entry
    // adapters: the helpers stay leaf-flat (no nested native query)
    // and their measured frames count in the complete 512-byte chain.
    let tail_side = unsafe { p11_object_side_get(&key, descriptor, 0).as_ref() };
    let tailed = filled && object_tail_fill(tail, tail_side, descriptor);
    let find_side = unsafe { p11_object_side_get(&key, descriptor, 0).as_ref() };
    let get_side = unsafe { p11_object_side_get(&key, descriptor, 0).as_ref() };
    let emitted = tailed
        && object_emit_find(
            tail,
            find_side,
            descriptor,
            rv,
            encode_return_gate(layout, joined),
        )
        && object_emit_get_attributes(
            tail,
            get_side,
            descriptor,
            rv,
            encode_return_gate(layout, joined),
        );
    // Length hygiene (spec §8.2): an unemitted return never resolves
    // its trailer (which deletes), so abandon the stash row here;
    // the next same-key entry overwrites or deletes.
    if Record::LENGTH && !emitted {
        length_return_abandon(&key);
    }
    // Submit the completed ring record only after successful
    // removal; otherwise discard it and fault. H7-E2: the shared
    // cleanup decision evaluates the retirement independently of
    // emission success, so a failed fill/emission still retires owned
    // state and no read runs after either failure.
    #[cfg(p11scope_journal_roots)]
    if JOURNAL && !emitted {
        journal_roots::program::gap();
        bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES);
    }
    let reason = JOURNAL_REASON_SYNC_RETURN_RESULT_LOST;
    #[cfg(p11scope_journal_roots)]
    let reason = if JOURNAL && emitted {
        // Length trailer (spec §8.2/§8.3): resolve the retained
        // evidence now that the join gate passed (no target read
        // before the join), and complete the matching END form. Base
        // records fold the dummy trailer away unused.
        let trailer = if Record::LENGTH {
            journal_roots::program::length_trailer_for_return(&key, ctx, rv, layout, joined)
        } else {
            LengthTrailer {
                version: 0,
                kind: 0,
                status: 0,
                reserved: [0; 4],
                value: 0,
            }
        };
        let completed = if Record::LENGTH {
            unsafe { journal_roots::program::complete_length(reservation.cast(), &key, false, &trailer) }
        } else {
            unsafe { journal_roots::program::complete(reservation.cast(), &key, false) }
        };
        let Some(reason) = completed
        else {
            // The flag conversion refused: the reservation holds no
            // header, so it can never submit. Retire the call like a
            // lost result, then gap, mirroring the reserve-failure arm.
            if start_remove_for::<JOURNAL>(&key, true, JOURNAL_REASON_SYNC_RETURN_RESULT_LOST)
                .is_err()
            {
                unsafe { p11_object_fault() };
                bump_evidence(EVIDENCE_UNMATCHED_RETURNS);
            }
            entry.discard(0);
            journal_roots::program::gap();
            bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES);
            return 0;
        };
        reason
    } else {
        reason
    };
    let outcome = emission_finalize(emitted, || {
        start_remove_for::<JOURNAL>(&key, true, reason).is_ok()
    });
    if !outcome.submitted {
        unsafe { p11_object_fault() };
        entry.discard(0);
        bump_evidence(EVIDENCE_UNMATCHED_RETURNS);
        return 0;
    }
    entry.submit(0);
    bump_produced(PRODUCED_EVENTS);
    0
}
