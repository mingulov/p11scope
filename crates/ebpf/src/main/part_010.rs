/// Count one completion under its CK_RV. An existing row is updated in place
/// with an atomic add; a missing row is created with BPF_NOEXIST, so a row
/// another program created meanwhile (on this CPU or another) is never
/// overwritten with a stale count, and that race falls back to the in-place
/// add. Only a full map or a failed update reports loss.
#[cfg(not(feature = "inventory-only"))]
#[inline(always)]
fn rv_count_add(key: &RvKey) -> bool {
    if let Some(cell) = RV_COUNTS.get_ptr_mut(key) {
        counter_add(cell, 1);
        return true;
    }
    // The initial count lives on the stack: a reference to a literal would be
    // placed in a .rodata literal pool, which loads as one more global-data map.
    let mut one = 0u64;
    // SAFETY: a plain local; the volatile store only keeps it off .rodata.
    unsafe { core::ptr::write_volatile(&mut one, 1) };
    if RV_COUNTS
        .insert(key, &one, aya_ebpf::bindings::BPF_NOEXIST as u64)
        .is_ok()
    {
        return true;
    }
    match RV_COUNTS.get_ptr_mut(key) {
        Some(cell) => {
            counter_add(cell, 1);
            true
        }
        None => false,
    }
}

#[cfg(not(feature = "inventory-only"))]
#[cfg(not(p11scope_journal_roots))]
#[uretprobe]
pub fn p11_return(ctx: RetProbeContext) -> u32 {
    keep_endpoint_stack(&ctx);
    if !stop_gate_enter() {
        return 0;
    }
    let rc = p11_return_impl::<false, false>(ctx);
    stop_gate_leave();
    rc
}

// Length hygiene for bailed returns (v0.8.0 keymeta Task 2, spec
// section 8.2): delete the stash row so an abandoned row is never
// trusted (the next same-key entry overwrites or deletes). Builds
// without the journal stash take the empty stub.
#[cfg(p11scope_journal_roots)]
#[cfg(not(feature = "inventory-only"))]
#[inline(always)]
fn length_return_abandon(key: &StartKey) {
    let _ = EVIDENCE_START.remove(key);
}

#[cfg(not(p11scope_journal_roots))]
#[cfg(not(feature = "inventory-only"))]
#[inline(always)]
fn length_return_abandon(_key: &StartKey) {}

#[cfg(not(feature = "inventory-only"))]
#[inline(always)]
fn p11_return_impl<const JOURNAL: bool, const LENGTH: bool>(ctx: RetProbeContext) -> u32 {
    let slot = slot_of(&ctx);
    if slot >= MAX_SLOTS {
        // No stash can exist: the entry validates the slot first, so an
        // invalid slot never retained.
        return 0;
    }
    // Same-object nesting suppression (v081): a suppressed inner's
    // return pops its frame and leaves silently (its entry already
    // counted the suppression); a tail-jump cascade completes the
    // app-called wrapper instead, crediting its slot below (the
    // wrapper's own START supplies timestamp, arguments and return
    // context; the cookie-derived descriptor stays the returning
    // link's, identical for same-name tail pairs); anything unmatched
    // runs the legacy path below exactly as before.
    let slot = match nest_return(helpers::bpf_get_current_pid_tgid(), slot, return_sp(&ctx)) {
        NestReturnAction::Silent => return 0,
        NestReturnAction::Complete(credit) => credit,
        NestReturnAction::Legacy => slot,
    };
    let Some(flags) = scope_flags() else {
        let key = StartKey {
            pid_tgid: helpers::bpf_get_current_pid_tgid(),
            slot,
            _pad: 0,
        };
        // H8-D birth marker: a return that lost its scope loses the
        // completion, so it dirties the leader row.
        #[cfg(any(p11scope_birth_marker, p11scope_journal_roots))]
        #[cfg(not(feature = "counter-broad"))]
        if JOURNAL || cfg!(p11scope_birth_marker) {
            unsafe {
                p11_instance_scope_gap();
            }
        }
        // Entry-time scope owns this pairing record. If a task migrates out
        // of a selected cgroup mid-call, clean it up without emitting an
        // out-of-scope event and disclose the lost completion.
        match start_remove_rc_for::<JOURNAL>(&key, false, JOURNAL_REASON_SCOPE_LOST) {
            0 => bump_evidence(EVIDENCE_UNMATCHED_RETURNS),
            -2 => {}
            _ => {
                unsafe { p11_object_fault() };
                bump_evidence(EVIDENCE_UNMATCHED_RETURNS);
            }
        }
        // Length hygiene (spec section 8.2): a bailed return abandons
        // its stash row; the next same-key entry overwrites or deletes,
        // so an abandoned row is never trusted.
        if LENGTH {
            length_return_abandon(&key);
        }
        return 0;
    };
    let key = StartKey {
        pid_tgid: helpers::bpf_get_current_pid_tgid(),
        slot,
        _pad: 0,
    };
    let Some(layout) = ret_probe_layout(&ctx) else {
        // H8-D birth marker: a return with a refused ABI loses the
        // completion, so it dirties the leader row.
        #[cfg(any(p11scope_birth_marker, p11scope_journal_roots))]
        #[cfg(not(feature = "counter-broad"))]
        if JOURNAL || cfg!(p11scope_birth_marker) {
            unsafe {
                p11_instance_scope_gap();
            }
        }
        start_discard_for::<JOURNAL>(&key, JOURNAL_REASON_ABI_REFUSED);
        bump_evidence(EVIDENCE_ABI_REFUSALS);
        if LENGTH {
            length_return_abandon(&key);
        }
        return 0;
    };
    // Dispatch under the same physical owner. No START reference crosses
    // an outlined call: the object branch receives only a raw live pointer.
    let start = unsafe { p11_owner_start_get(&key, 0) };
    if start.is_null() {
        // H8-D birth marker: a return without START loses the
        // completion. Absence and owner-custody refusal share this NULL,
        // so both dirty the leader row.
        #[cfg(any(p11scope_birth_marker, p11scope_journal_roots))]
        #[cfg(not(feature = "counter-broad"))]
        if JOURNAL || cfg!(p11scope_birth_marker) {
            unsafe {
                p11_instance_scope_gap();
            }
        }
        if LENGTH {
            length_return_abandon(&key);
        }
        return 0;
    }
    if cfg!(feature = "counter-broad") && unsafe { (*start).object_required } != 0 {
        start_discard_for::<JOURNAL>(&key, JOURNAL_REASON_ABI_REFUSED);
        unsafe { p11_object_fault() };
        bump_evidence(EVIDENCE_UNMATCHED_RETURNS);
        if LENGTH {
            length_return_abandon(&key);
        }
        return 0;
    }
    // H8-D birth marker: the outlined return halves gap the leader row
    // in place at their own lost-call arms (a 12-byte global frame at
    // depth 3, inside the 512-byte chain). No lost code crosses to the
    // root: the 6.1/5.15 verifiers explore the pre-marker tail shape.
    #[cfg(p11scope_journal_roots)]
    if JOURNAL {
        return if unsafe { (*start).object_required } == 0 {
            if LENGTH {
                journal_roots::program::ordinary_return::<JournalEndLength>(
                    ctx, &key, start, flags, layout,
                )
            } else {
                journal_roots::program::ordinary_return::<JournalEndFull>(
                    ctx, &key, start, flags, layout,
                )
            }
        } else if LENGTH {
            object_return::<true, JournalEndLength>(ctx, &key, start, flags, layout)
        } else {
            object_return::<true, p11scope_ebpf_common::object_journal::JournalEndFull>(
                ctx, &key, start, flags, layout,
            )
        };
    }
    if unsafe { (*start).object_required } == 0 {
        ordinary_return(ctx, &key, start, flags, layout)
    } else {
        object_return_ordinary(ctx, &key, start, flags, layout)
    }
}

#[cfg(not(feature = "inventory-only"))]
#[derive(Clone, Copy)]
struct ReturnAccounting {
    now: u64,
    delta: u64,
    rv: u64,
}

#[cfg(not(feature = "inventory-only"))]
#[inline(always)]
fn account_return(
    ctx: &RetProbeContext,
    slot: u32,
    entry_ns: u64,
    layout: LinuxLayout,
) -> ReturnAccounting {
    #[cfg(feature = "counter-counts")]
    let (now, delta) = (0, 0);
    #[cfg(feature = "counter-counts")]
    let _ = entry_ns;
    #[cfg(not(feature = "counter-counts"))]
    let now = unsafe { helpers::bpf_ktime_get_ns() };
    #[cfg(not(feature = "counter-counts"))]
    let delta = now.saturating_sub(entry_ns);
    let rv = normalize_target_word(ctx.ret(), layout);

    if let Some(stats) = STATS.get_ptr_mut(slot) {
        // SAFETY: a live per-CPU cell; only field addresses are taken. Every
        // sum is an atomic add (a preempting program can share this CPU).
        // Ordinary `max_ns` stays best-effort. Private counter timing uses
        // the shared bounded exact-maximum policy and sticky health instead.
        unsafe {
            counter_add(core::ptr::addr_of_mut!((*stats).returned), 1);
            #[cfg(not(feature = "counter-counts"))]
            {
                counter_add(core::ptr::addr_of_mut!((*stats).total_ns), delta);
                #[cfg(feature = "counter-broad")]
                counter_max(core::ptr::addr_of_mut!((*stats).max_ns), delta);
                #[cfg(not(feature = "counter-broad"))]
                if delta > (*stats).max_ns {
                    (*stats).max_ns = delta;
                }
                #[cfg(not(feature = "counter-timestamps"))]
                {
                    let b = bucket_of(delta) as usize;
                    if b < (*stats).buckets.len() {
                        counter_add(core::ptr::addr_of_mut!((*stats).buckets[b]), 1);
                    }
                }
            }
            if rv != 0 && rv != 0x204 {
                counter_add(core::ptr::addr_of_mut!((*stats).errors), 1);
            }
        }
    }

    let rk = RvKey { slot, _pad: 0, rv };
    if !rv_count_add(&rk) {
        bump_evidence(EVIDENCE_RV_UPDATE_FAILURES);
    }

    ReturnAccounting { now, delta, rv }
}

// C_AsyncGetID return facts. Only an OK GetID is examined: a null
// output pointer produced no id, and an unreadable one leaves no trusted
// id; both mark the value unreadable with exactly one evidence bump
// (a failed entry arg read also leaves out_ptr zeroed, so that
// unreachable corner double-counts). A readable id is written through
// `out`; the caller's default stays otherwise. Outlined so the verifier
// explores this branch tree once instead of at every inlined return
// site; the scalar u32 return keeps the BTF prototype register-sized.
#[cfg(not(feature = "inventory-only"))]
#[inline(never)]
fn async_get_id_fact(
    out_ptr: u64,
    rv: u64,
    lifecycle: u8,
    layout: LinuxLayout,
    out: &mut u64,
) -> u32 {
    if rv != 0 || lifecycle != lifecycle::ASYNC_GET_ID {
        return 0;
    }
    if out_ptr == 0 {
        bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES);
        return capture::ASYNC_VALUE_UNREADABLE;
    }
    match read_word(out_ptr, layout) {
        Ok(value) => {
            *out = value;
            0
        }
        Err(_) => {
            bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES);
            capture::ASYNC_VALUE_UNREADABLE
        }
    }
}

#[cfg(not(feature = "inventory-only"))]
#[inline(always)]
fn capture_return_facts<const DEFER_ROUTING: bool>(
    ctx: &RetProbeContext,
    start: &CallStart,
    flags: u64,
    layout: LinuxLayout,
    accounting: ReturnAccounting,
) -> ReturnEventFacts {
    // In-place downgrade (A′): the return facts narrow exactly
    // when the entry saw the switch set. The bit comes from START,
    // never a live re-read, so a flip between entry and return
    // cannot split the call; the transport bit is masked from the
    // emitted capture word. The object side-row descriptor below
    // still comes from the link cookie: one link, so the cookie
    // descriptor is the bound descriptor (object_required - 1), and
    // a mismatch refuses on the existing fault arm.
    let semantics = if capture::switched_at_entry(start.capture) {
        SlotSemantics::COUNT_ONLY
    } else {
        semantics_of(ctx)
    };
    let mut mechanism = start.mechanism;
    let mut capture_flags = capture::without_switch_bit(start.capture);
    if flags & FLAG_POLICY_ALLOWLISTED != 0
        && return_allows_mechanism(accounting.rv)
        && start.mechanism_ptr != 0
    {
        match read_word(start.mechanism_ptr, layout) {
            Ok(value) => {
                // Mechanism ids are public constants: outside the
                // journal lane, publish the id with its call/error
                // counts even without registry membership, flagged
                // unregistered — but only when the value fits the
                // portable 32-bit mechanism space. A wider word is
                // not a public constant (a truncating provider could
                // pass through uninitialized upper bytes); it stays
                // unpublished. The journal lane keeps withholding
                // (its validator pins the capture transition set).
                // Parameters stay undecoded in both; the evidence
                // total counts every occurrence in both, including
                // wider-than-32-bit values.
                let member = unsafe { MECH_SHAPE.get(&value) }.is_some();
                if member || (!DEFER_ROUTING && value <= 0xFFFF_FFFF) {
                    mechanism = value;
                    capture_flags = (capture_flags & !capture::MECHANISM_MASK)
                        | capture::MECHANISM_VALUE;
                    if !member {
                        capture_flags |= capture::MECHANISM_UNREGISTERED;
                    }
                }
                if !member {
                    bump_evidence(EVIDENCE_UNREGISTERED_MECHANISMS);
                }
            }
            Err(_) => {
                capture_flags = (capture_flags & !capture::MECHANISM_MASK)
                    | capture::MECHANISM_UNREADABLE
                    | capture::ARG_READ_FAILURE;
                bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES);
            }
        }
    }
    let mut session = start.session;
    if semantics.lifecycle == lifecycle::OPEN_SESSION
        && start.out_ptr != 0
        && (accounting.rv == 0 || accounting.rv == 0x204)
    {
        // C_OpenSession wrote the handle by now. Only trust it on success.
        match read_word(start.out_ptr, layout) {
            Ok(value) => session = value,
            Err(_) => bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES),
        }
    }
    let mut async_value = start.async_value;
    // The GetID return facts run in one outlined helper (verified once,
    // not at every inlined return site); the entry default stays unless
    // a successful read overwrites it.
    capture_flags |= async_get_id_fact(
        start.out_ptr,
        accounting.rv,
        semantics.lifecycle,
        layout,
        &mut async_value,
    );

    ReturnEventFacts {
        ts_ns: accounting.now,
        duration_ns: accounting.delta,
        rv: accounting.rv,
        mechanism,
        session,
        async_value,
        capture_flags,
        pid_tgid: if DEFER_ROUTING {
            0
        } else {
            helpers::bpf_get_current_pid_tgid()
        },
        cgroup_id: if DEFER_ROUTING {
            0
        } else {
            unsafe { helpers::bpf_get_current_cgroup_id() }
        },
        root_affiliation: if DEFER_ROUTING {
            0
        } else {
            unsafe { p11_root_current_tag() }
        },
    }
}

#[cfg(not(feature = "inventory-only"))]
#[inline(never)]
fn ordinary_return(
    ctx: RetProbeContext,
    key: &StartKey,
    start: *const CallStart,
    flags: u64,
    layout: LinuxLayout,
) -> u32 {
    let ctx = &ctx;
    let key = *key;
    // Preserve the ordinary snapshot and checked early retirement. The copy
    // is the only START data used after removal; no map reference survives.
    let start = unsafe { *start };
    if owned_start_remove(&key, true).is_err() {
        unsafe { p11_object_fault() };
        bump_evidence(EVIDENCE_UNMATCHED_RETURNS);
        return 0;
    }
    let accounting = account_return(ctx, key.slot, start.ts_ns, layout);
    if cfg!(feature = "counter-broad") || flags & FLAG_POLICY_AGGREGATE != 0 {
        return 0;
    }
    let mut image = ImageIdentity::default();
    if unsafe { p11_link_current_identity(&mut image) } != 1
        || !image_pair_matches(start.image, image)
    {
        bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES);
        // H8-D birth marker: an identity-mismatched return loses the
        // completion, so it gaps here in place at depth 3.
        #[cfg(p11scope_birth_marker)]
        #[cfg(not(feature = "counter-broad"))]
        unsafe {
            p11_instance_scope_gap();
        }
        return 0;
    }
    let facts = capture_return_facts::<false>(ctx, &start, flags, layout, accounting);
    match EVENTS.reserve::<EventRecord>(0) {
        Some(mut e) => {
            let raw = e.as_mut_ptr();
            unsafe {
                fill_call_event(
                    core::ptr::addr_of_mut!((*raw).event),
                    &start,
                    key.slot,
                    &facts,
                );
                let _ = p11_instance_return(&key, core::ptr::addr_of_mut!((*raw).continuity));
            }
            e.submit(0);
            bump_produced(PRODUCED_EVENTS);
            0
        }
        None => {
            bump_evidence(EVIDENCE_RING_LOSS);
            // H8-D birth marker: a ring-loss return loses the
            // completion. The gap runs here in place.
            #[cfg(p11scope_birth_marker)]
            #[cfg(not(feature = "counter-broad"))]
            unsafe {
                p11_instance_scope_gap();
            }
            0
        }
    }
}
