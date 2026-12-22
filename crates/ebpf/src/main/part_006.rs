/// Decode allowlisted `CK_MECHANISM` parameters for `shape` at `pmech`,
/// writing the result into `output.p0/p1/p2`. Anything unexpected —
/// an `ulParameterLen` that matches no known layout, null `pParameter`, or
/// any failed read — leaves `p0/p1/p2` untouched (they are already zeroed by
/// the caller): partial decodes are never emitted, and an unrecognized length
/// is never guessed at. The return value is the decoded shape, `shape::NONE`
/// when no exact supported parameter layout applies, or
/// `PARAMS_DECODE_FAILURE` when a required read or boundary check fails.
///
/// PKCS#11 has two incompatible `CK_GCM_PARAMS` layouts in the wild: the
/// legacy v2.20 one (five target words) and the current v2.40/OASIS one (six
/// target words, which inserts `ulIvBits`). Reusing the legacy offsets against
/// a modern struct — as this function
/// used to, guarding only `ulParameterLen >= 40` — reads `CK_GCM_PARAMS.pAAD`
/// (a userspace pointer) into what the caller believes is `ulAADLen`. The
/// match below is deliberately an *exact* length match per layout, never
/// `>=`: a length that fits neither known layout means the field offsets
/// are unknown, and guessing is exactly what caused that disclosure.
///
/// Reads exactly two `CK_MECHANISM` fields (`ulParameterLen` at word 2,
/// `pParameter` at word 1) plus three shape-specific target-width scalars at
/// fixed offsets from `pParameter`. For GCM, `pIv`/`pAAD` — pointers, at
/// offset 0 always and offset 16 or 24 depending on layout — are never
/// read; only the three length/count scalars are.
#[cfg(feature = "unsafe-unvalidated-metadata")]
#[repr(C)]
struct ParamsOutput {
    p0: u64,
    p1: u64,
    p2: u64,
}

#[cfg(feature = "unsafe-unvalidated-metadata")]
const PARAMS_DECODE_FAILURE: u32 = u32::MAX;

#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: [(); 24] = [(); core::mem::size_of::<ParamsOutput>()];
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::align_of::<ParamsOutput>() == core::mem::align_of::<u64>());
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(ParamsOutput, p0) == 0);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(ParamsOutput, p1) == 8);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(ParamsOutput, p2) == 16);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () =
    assert!(core::mem::offset_of!(CallStart, p1) == core::mem::offset_of!(CallStart, p0) + 8);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () =
    assert!(core::mem::offset_of!(CallStart, p2) == core::mem::offset_of!(CallStart, p0) + 16);

#[cfg(feature = "unsafe-unvalidated-metadata")]
#[unsafe(no_mangle)]
#[inline(never)]
#[allow(private_interfaces)]
pub unsafe extern "C" fn p11_decode_params(
    pmech: u64,
    sh: u32,
    word_bytes: u32,
    output: *mut ParamsOutput,
) -> u32 {
    if output.is_null() {
        return PARAMS_DECODE_FAILURE;
    }
    let is_ilp32 = match word_bytes {
        4 => true,
        8 => false,
        _ => return PARAMS_DECODE_FAILURE,
    };
    // SAFETY: null was rejected above; the caller owns this contiguous
    // three-word output region for the duration of the global function call.
    let output = unsafe { &mut *output };
    if is_ilp32 {
        decode_params_impl::<true>(pmech, sh, output)
    } else {
        decode_params_impl::<false>(pmech, sh, output)
    }
}

#[cfg(feature = "unsafe-unvalidated-metadata")]
#[inline(never)]
fn decode_params_impl<const IS_ILP32: bool>(pmech: u64, sh: u32, output: &mut ParamsOutput) -> u32 {
    let layout = if IS_ILP32 {
        LinuxLayout::Ilp32
    } else {
        LinuxLayout::Lp64
    };
    let width = layout.word_bytes() as u64;
    // CK_MECHANISM.ulParameterLen is the third target word. Read
    // first: which offsets (if any) apply depends on it.
    let Some(param_len_addr) = pmech.checked_add(width * 2) else {
        return PARAMS_DECODE_FAILURE;
    };
    let Ok(param_len) = read_word(param_len_addr, layout) else {
        return PARAMS_DECODE_FAILURE;
    };
    let (o0, o1, o2, out_shape) = match (sh, param_len) {
        // CK_RSA_PKCS_PSS_PARAMS { hashAlg, mgf, sLen }.
        (shape::RSA_PKCS_PSS, len) if len == width * 3 => {
            (0, width, width * 2, shape::RSA_PKCS_PSS)
        }
        // CK_GCM_PARAMS, legacy v2.20 layout (20/40 bytes):
        // { pIv, ulIvLen, pAAD, ulAADLen, ulTagBits }.
        (shape::GCM, len) if len == width * 5 => (width, width * 3, width * 4, shape::GCM_V220),
        // CK_GCM_PARAMS, v2.40/OASIS layout (24/48 bytes):
        // { pIv, ulIvLen, ulIvBits, pAAD, ulAADLen, ulTagBits }.
        (shape::GCM, len) if len == width * 6 => (width, width * 4, width * 5, shape::GCM_V240),
        _ => return shape::NONE,
    };
    // CK_MECHANISM.pParameter is the second target word.
    let Some(pparam_addr) = pmech.checked_add(width) else {
        return PARAMS_DECODE_FAILURE;
    };
    let Ok(pparam) = read_word(pparam_addr, layout) else {
        return PARAMS_DECODE_FAILURE;
    };
    if pparam == 0 {
        return shape::NONE;
    }
    let (Some(a0), Some(a1), Some(a2)) = (
        pparam.checked_add(o0),
        pparam.checked_add(o1),
        pparam.checked_add(o2),
    ) else {
        return PARAMS_DECODE_FAILURE;
    };
    let r0 = read_word(a0, layout);
    let r1 = read_word(a1, layout);
    let r2 = read_word(a2, layout);
    if let (Ok(a), Ok(b), Ok(c)) = (r0, r1, r2) {
        output.p0 = a;
        output.p1 = b;
        output.p2 = c;
        out_shape
    } else {
        PARAMS_DECODE_FAILURE
    }
}

#[cfg(feature = "unsafe-unvalidated-metadata")]
#[repr(C)]
struct TemplateOutput {
    types: [u64; MAX_ATTRS],
    count: u32,
    total: u32,
    bools: u32,
    seen: u32,
}

#[cfg(feature = "unsafe-unvalidated-metadata")]
const TEMPLATE_WALK_FAILURE: u32 = 1;

#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::size_of::<TemplateOutput>() == 80);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::align_of::<TemplateOutput>() == core::mem::align_of::<u64>());
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(TemplateOutput, types) == 0);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(TemplateOutput, count) == 64);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(TemplateOutput, total) == 68);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(TemplateOutput, bools) == 72);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(TemplateOutput, seen) == 76);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(CallStart, attr_types) == 96);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(CallStart, attr_count) == 160);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(CallStart, attr_total) == 164);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(CallStart, attr_bools) == 168);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(CallStart, attr_bools_seen) == 172);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(CallStart, attr_types1) == 176);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(CallStart, attr_count1) == 240);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(CallStart, attr_total1) == 244);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(CallStart, attr_bools1) == 248);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(CallStart, attr_bools_seen1) == 252);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(CallStart, capture) == 256);

#[cfg(feature = "unsafe-unvalidated-metadata")]
#[unsafe(no_mangle)]
#[inline(never)]
#[allow(private_interfaces)]
pub unsafe extern "C" fn p11_walk_template(
    ptemplate: u64,
    count: u64,
    word_bytes: u32,
    output: *mut TemplateOutput,
) -> u32 {
    if output.is_null() {
        return TEMPLATE_WALK_FAILURE;
    }
    let is_ilp32 = match word_bytes {
        4 => true,
        8 => false,
        _ => return TEMPLATE_WALK_FAILURE,
    };
    // SAFETY: null was rejected above. The caller owns exactly one contiguous
    // template-output region for the duration of this global call.
    let output = unsafe { &mut *output };
    if is_ilp32 {
        walk_template_impl::<true>(ptemplate, count, output)
    } else {
        walk_template_impl::<false>(ptemplate, count, output)
    }
}

/// The types-only walk behind the same global boundary as
/// [`p11_walk_template`]: attribute *types* only, never values, written into
/// the caller's template-output region. A separate global rather than a mode
/// flag, so the full walker's verification is untouched. Older verifiers
/// verify a global once; the previous direct local calls made the types entry
/// program re-explore the walk per caller state and exceed the 1,000,000
/// instruction budget on Ubuntu 5.15.
#[cfg(feature = "unsafe-unvalidated-metadata")]
#[unsafe(no_mangle)]
#[inline(never)]
#[allow(private_interfaces)]
pub unsafe extern "C" fn p11_walk_template_types(
    ptemplate: u64,
    count: u64,
    word_bytes: u32,
    output: *mut TemplateOutput,
) -> u32 {
    if output.is_null() {
        return TEMPLATE_WALK_FAILURE;
    }
    let is_ilp32 = match word_bytes {
        4 => true,
        8 => false,
        _ => return TEMPLATE_WALK_FAILURE,
    };
    // SAFETY: null was rejected above. The caller owns exactly one contiguous
    // template-output region for the duration of this global call.
    let output = unsafe { &mut *output };
    if is_ilp32 {
        walk_template_types::<true>(ptemplate, count, output)
    } else {
        walk_template_types::<false>(ptemplate, count, output)
    }
}

/// Walk at most `MAX_ATTRS` entries of `pTemplate`, recording each entry's
/// *type* only into `output.types` — `pValue` is never read except for
/// the policy-boolean allowlist under the `ulValueLen == 1` gate below.
/// `output.total` is always set from `count`, so a template longer than the
/// cap (or one abandoned early by a read failure) stays visible as
/// truncation evidence rather than being silently trimmed.
///
/// The loop bound is the constant `MAX_ATTRS`, not `count`, so the
/// verifier can prove termination; the `i >= count` check inside just
/// stops early for shorter templates. Any read failure for an entry —
/// including a bad `pTemplate` itself — stops the walk immediately;
/// entries already captured are kept, nothing is skipped ahead or guessed.
#[cfg(feature = "unsafe-unvalidated-metadata")]
#[inline(always)]
fn walk_template<const TYPES_ONLY: bool, const SECOND: bool>(
    ptemplate: u64,
    count: u64,
    layout: LinuxLayout,
    start: &mut CallStart,
) {
    const {
        assert!(!TYPES_ONLY || !SECOND);
    }
    if TYPES_ONLY {
        // The types-only entry program reaches the walk through its own
        // global, exactly like the full walk below: the layout dispatch lives
        // inside the global, which older verifiers explore once.
        let output = unsafe {
            (start as *mut CallStart)
                .cast::<u8>()
                .add(core::mem::offset_of!(CallStart, attr_types))
                .cast::<TemplateOutput>()
        };
        let status = unsafe {
            p11_walk_template_types(ptemplate, count, layout.word_bytes() as u32, output)
        };
        if status != 0 {
            capture_failure(start);
        }
        return;
    }
    let offset = if SECOND {
        core::mem::offset_of!(CallStart, attr_types1)
    } else {
        core::mem::offset_of!(CallStart, attr_types)
    };
    let output = unsafe {
        (start as *mut CallStart)
            .cast::<u8>()
            .add(offset)
            .cast::<TemplateOutput>()
    };
    let status = unsafe { p11_walk_template(ptemplate, count, layout.word_bytes() as u32, output) };
    if status != 0 {
        capture_failure(start);
    }
}

#[cfg(feature = "unsafe-unvalidated-metadata")]
#[inline(never)]
fn walk_template_types<const IS_ILP32: bool>(
    ptemplate: u64,
    count: u64,
    output: &mut TemplateOutput,
) -> u32 {
    let layout = if IS_ILP32 {
        LinuxLayout::Ilp32
    } else {
        LinuxLayout::Lp64
    };
    let total = count.min(u32::MAX as u64) as u32;
    output.total = total;
    for i in 0..MAX_ATTRS {
        if (i as u64) >= count {
            break;
        }
        let width = layout.word_bytes() as u64;
        let Some(base) = ptemplate.checked_add((i as u64) * width * 3) else {
            return TEMPLATE_WALK_FAILURE;
        };
        let Ok(attr_type) = read_word(base, layout) else {
            return TEMPLATE_WALK_FAILURE;
        };
        output.types[i] = attr_type;
        output.count += 1;
    }
    0
}

#[cfg(feature = "unsafe-unvalidated-metadata")]
#[inline(never)]
fn walk_template_impl<const IS_ILP32: bool>(
    ptemplate: u64,
    count: u64,
    output: &mut TemplateOutput,
) -> u32 {
    let layout = if IS_ILP32 {
        LinuxLayout::Ilp32
    } else {
        LinuxLayout::Lp64
    };
    let total = count.min(u32::MAX as u64) as u32;
    output.total = total;
    for i in 0..MAX_ATTRS {
        if (i as u64) >= count {
            break;
        }
        // CK_ATTRIBUTE { CK_ATTRIBUTE_TYPE type; CK_VOID_PTR pValue;
        // CK_ULONG ulValueLen; } — three target words. `type` is read first and is
        // the only field ever read for a non-allowlisted attribute.
        let width = layout.word_bytes() as u64;
        let Some(base) = ptemplate.checked_add((i as u64) * width * 3) else {
            return TEMPLATE_WALK_FAILURE;
        };
        let Ok(t) = read_word(base, layout) else {
            return TEMPLATE_WALK_FAILURE;
        };
        let attr_type = t;
        output.types[i] = attr_type;
        output.count += 1;

        // Policy-boolean allowlist only: read ulValueLen (word 2) next,
        // and only when it is exactly 1 read the single CK_BBOOL byte at
        // pValue (word 1). This length gate is load-bearing: it is what
        // keeps a CKA_VALUE or CKA_LABEL from ever being read even if a
        // type were mis-listed on the allowlist. Type checked first, then
        // length, then the single byte — in that order, always.
        // CK_ATTRIBUTE_TYPE is full-width on LP64 and remains so in the
        // event. Only standard low-width values can enter the boolean
        // allowlist; a vendor type with matching low bits must not alias it.
        if attr_type > u32::MAX as u64 {
            continue;
        }
        let bool_type = attr_type as u32;
        let Some(mask) = (unsafe { ATTR_BOOL_BITS.get(&bool_type) }).copied() else {
            continue;
        };
        // Read the two remaining CK_ATTRIBUTE fields together only after
        // the type allowlist matched. This preserves the privacy order while
        // keeping the verifier from exploring two independent read failures.
        let Some(value_addr) = base.checked_add(width) else {
            return TEMPLATE_WALK_FAILURE;
        };
        let Ok([pvalue, len]) = read_word_pair(value_addr, layout) else {
            return TEMPLATE_WALK_FAILURE;
        };
        if len != 1 {
            continue;
        }
        let Ok(b) = (unsafe { helpers::bpf_probe_read_user(pvalue as *const u8) }) else {
            return TEMPLATE_WALK_FAILURE;
        };
        output.seen |= mask;
        if b != 0 {
            output.bools |= mask;
        }
    }
    0
}
