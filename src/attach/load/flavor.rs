//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/load.rs

use super::*;

pub(in crate::attach) fn embedded_adapter_symbol_matches(symbol: &str, helper: &str) -> bool {
    let Some(path) = symbol.strip_prefix("_RNvC") else {
        return false;
    };
    let path = if let Some(disambiguated) = path.strip_prefix('s') {
        let Some((base62, path)) = disambiguated.split_once('_') else {
            return false;
        };
        if base62.is_empty() || !base62.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
            return false;
        }
        path
    } else {
        path
    };
    path == format!("13p11scope_ebpf{}{helper}", helper.len())
}

/// Flavor of the embedded Detailed BPF object, probed from its bytes rather
/// than from the Cargo features the observer was built with. `stubbed` is
/// true when object-attribute capture is stubbed (P0); `unsafe_present` is
/// true when the unsafe-unvalidated-metadata decoders are compiled in.
/// Output and policy report the bytes: a stale or mismatched embedded object
/// must never let output claim P0 while the loaded program does FULL reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EmbeddedFlavor {
    pub stubbed: bool,
    pub unsafe_present: bool,
}

/// Why the embedded flavor could not be determined: the object does not
/// parse, or its capture evidence is missing, ambiguous or half-wired.
/// A production refusal, never a panic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FlavorProbeError {
    pub(in crate::attach) reason: String,
}

impl FlavorProbeError {
    pub(in crate::attach) fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }

    pub(crate) fn reason(&self) -> &str {
        &self.reason
    }
}

impl std::fmt::Display for FlavorProbeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.reason)
    }
}

impl std::error::Error for FlavorProbeError {}

/// Production byte probe: link the entry root and locate the request
/// reader. The test-only `embedded_object_capture_entry` delegates here;
/// every missing or ambiguous input is an error (a refusal), never a panic.
pub(in crate::attach) fn probed_capture_entry(
    mut parsed: aya_obj::Object,
) -> Result<(aya_obj::Function, u32), FlavorProbeError> {
    let reader = "p11_request_cell";
    let mut matches = parsed
        .functions
        .values()
        .filter(|function| function.name == reader);
    let function = matches
        .next()
        .ok_or_else(|| FlavorProbeError::new("embedded Detailed object lacks request reader"))?;
    if matches.next().is_some() {
        return Err(FlavorProbeError::new("ambiguous embedded request reader"));
    }
    let reader_id = parsed
        .btf
        .as_ref()
        .ok_or_else(|| FlavorProbeError::new("embedded object needs original BTF"))?
        .id_by_type_name_kind(reader, aya_obj::btf::BtfKind::Func)
        .map_err(|_| FlavorProbeError::new("embedded request reader needs original BTF FUNC"))?;
    if function.func_info.func_info.len() != 1 {
        return Err(FlavorProbeError::new("ambiguous request function info"));
    }
    if function.func_info.func_info[0].type_id != reader_id {
        return Err(FlavorProbeError::new(
            "request reader function info must bind its original BTF FUNC",
        ));
    }
    let entry = parsed
        .programs
        .get("p11_entry")
        .ok_or_else(|| FlavorProbeError::new("embedded Detailed object lacks entry"))?;
    let key = entry.function_key();
    if parsed
        .functions
        .values()
        .filter(|function| function.name == "p11_entry")
        .count()
        != 1
    {
        return Err(FlavorProbeError::new("ambiguous embedded entry function"));
    }
    if parsed
        .functions
        .get(&key)
        .is_none_or(|function| function.name != "p11_entry")
    {
        return Err(FlavorProbeError::new("ambiguous embedded entry function"));
    }
    let text_sections = parsed
        .functions
        .keys()
        .map(|(section, _)| *section)
        .collect();
    // Link only the entry root. Inspect return size independently, so changing
    // a return body cannot fabricate entry-reader reachability.
    parsed.programs.retain(|name, _| name == "p11_entry");
    parsed.relocate_calls(&text_sections).map_err(|error| {
        FlavorProbeError::new(format!("embedded entry calls do not relocate: {error}"))
    })?;
    let entry = parsed
        .functions
        .remove(&key)
        .ok_or_else(|| FlavorProbeError::new("linked entry went missing after relocation"))?;
    Ok((entry, reader_id))
}

/// Production byte probe: link the return root and locate the stable
/// reader. Mirrors `probed_capture_entry`: every missing or ambiguous
/// input is an error (a refusal), never a panic.
pub(in crate::attach) fn probed_capture_return(
    mut parsed: aya_obj::Object,
) -> Result<(aya_obj::Function, u32), FlavorProbeError> {
    let reader = "p11_stable_cell";
    let mut matches = parsed
        .functions
        .values()
        .filter(|function| function.name == reader);
    let function = matches
        .next()
        .ok_or_else(|| FlavorProbeError::new("embedded Detailed object lacks stable reader"))?;
    if matches.next().is_some() {
        return Err(FlavorProbeError::new("ambiguous embedded stable reader"));
    }
    let reader_id = parsed
        .btf
        .as_ref()
        .ok_or_else(|| FlavorProbeError::new("embedded object needs original BTF"))?
        .id_by_type_name_kind(reader, aya_obj::btf::BtfKind::Func)
        .map_err(|_| FlavorProbeError::new("embedded stable reader needs original BTF FUNC"))?;
    if function.func_info.func_info.len() != 1 {
        return Err(FlavorProbeError::new("ambiguous stable function info"));
    }
    if function.func_info.func_info[0].type_id != reader_id {
        return Err(FlavorProbeError::new(
            "stable reader function info must bind its original BTF FUNC",
        ));
    }
    let entry = parsed
        .programs
        .get("p11_return")
        .ok_or_else(|| FlavorProbeError::new("embedded Detailed object lacks return"))?;
    let key = entry.function_key();
    if parsed
        .functions
        .values()
        .filter(|function| function.name == "p11_return")
        .count()
        != 1
    {
        return Err(FlavorProbeError::new("ambiguous embedded return function"));
    }
    if parsed
        .functions
        .get(&key)
        .is_none_or(|function| function.name != "p11_return")
    {
        return Err(FlavorProbeError::new("ambiguous embedded return function"));
    }
    let text_sections = parsed
        .functions
        .keys()
        .map(|(section, _)| *section)
        .collect();
    // Link only the return root. Inspect entry size independently, so changing
    // an entry body cannot fabricate return-reader reachability.
    parsed.programs.retain(|name, _| name == "p11_return");
    parsed.relocate_calls(&text_sections).map_err(|error| {
        FlavorProbeError::new(format!("embedded return calls do not relocate: {error}"))
    })?;
    let entry = parsed
        .functions
        .remove(&key)
        .ok_or_else(|| FlavorProbeError::new("linked return went missing after relocation"))?;
    Ok((entry, reader_id))
}

/// Production byte probe: whether the linked root reaches its reader
/// through real calls. The entry side links the entry root against the
/// request reader and the return side links the return root against the
/// stable reader; the test-only `embedded_entry_reaches_reader` delegates
/// here: malformed function info is an error, never a panic.
pub(in crate::attach) fn probed_entry_reaches_reader(
    entry: &aya_obj::Function,
    reader_id: u32,
) -> Result<bool, FlavorProbeError> {
    use std::ops::Bound::{Excluded, Unbounded};
    let functions: BTreeMap<_, _> = entry
        .func_info
        .func_info
        .iter()
        .map(|info| (info.insn_off as usize, info.type_id))
        .collect();
    if functions.len() != entry.func_info.func_info.len() {
        return Err(FlavorProbeError::new("ambiguous linked function info"));
    }
    if functions.first_key_value().map(|(start, _)| *start) != Some(0) {
        return Err(FlavorProbeError::new(
            "linked entry function info must start at 0",
        ));
    }
    if !functions
        .keys()
        .all(|start| *start < entry.instructions.len())
    {
        return Err(FlavorProbeError::new(
            "linked entry function info out of range",
        ));
    }
    let mut seen = BTreeSet::new();
    let mut pending = vec![0];
    while let Some(start) = pending.pop() {
        if !seen.insert(start) {
            continue;
        }
        let end = functions
            .range((Excluded(start), Unbounded))
            .next()
            .map_or(entry.instructions.len(), |(end, _)| *end);
        for (at, instruction) in entry.instructions.iter().enumerate().take(end).skip(start) {
            if instruction.code == 0x85 && instruction.src_reg() == 1 {
                let target = (at + 1)
                    .checked_add_signed(instruction.imm as isize)
                    .ok_or_else(|| {
                        FlavorProbeError::new("linked entry call target is out of range")
                    })?;
                if !functions.contains_key(&target) {
                    return Err(FlavorProbeError::new(
                        "linked entry call lacks exact function info",
                    ));
                }
                pending.push(target);
            }
        }
    }
    Ok(seen.iter().any(|start| functions[start] == reader_id))
}

/// Production byte probe: stubbed vs wired attribute capture from parsed
/// bytes. The test-only `embedded_object_capture_is_stubbed` delegates
/// here: the return adapter must match exactly, and be stubbed exactly
/// when the entry root does not reach the request reader. A return
/// adapter is stubbed only when it is small (under 300 instructions)
/// and blind (its root never reaches the stable reader): outlining for
/// verifier headroom shrinks wired adapters without unwiring them.
/// Missing, ambiguous or half-wired evidence is an error (a refusal),
/// never a panic.
pub(in crate::attach) fn probed_capture_is_stubbed(
    parsed: aya_obj::Object,
) -> Result<bool, FlavorProbeError> {
    let mut matches = parsed.functions.values().filter(|function| {
        embedded_adapter_symbol_matches(&function.name, "object_emit_get_attributes")
    });
    let emit = matches
        .next()
        .ok_or_else(|| {
            FlavorProbeError::new("embedded Detailed object has no exact return adapter")
        })?
        .instructions
        .len();
    if matches.next().is_some() {
        return Err(FlavorProbeError::new(
            "embedded Detailed object has several exact return adapters",
        ));
    }
    let (entry, reader_id) = probed_capture_entry(parsed.clone())?;
    let entry_stub = !probed_entry_reaches_reader(&entry, reader_id)?;
    // Big adapters are wired without further evidence (the historical
    // rule); small ones must also prove blindness before they count as
    // stubbed, so an outlined-but-wired adapter cannot misclassify.
    let emit_stub = if emit < 300 {
        let (ret, stable_id) = probed_capture_return(parsed)?;
        !probed_entry_reaches_reader(&ret, stable_id)?
    } else {
        false
    };
    if entry_stub != emit_stub {
        return Err(FlavorProbeError::new(
            "half-wired embedded object: the entry program and the return adapter disagree about attribute capture",
        ));
    }
    Ok(entry_stub)
}

/// Production byte probe: whether the unsafe-unvalidated-metadata decoders
/// are present. Present means every unsafe entry program and every
/// unsafe-only policy map is in the object; absent means none is. Any
/// mixture is half-wired evidence and an error, never a guess.
pub(in crate::attach) fn probed_unsafe_is_present(
    parsed: &aya_obj::Object,
) -> Result<bool, FlavorProbeError> {
    let mut present = Vec::new();
    let mut absent = Vec::new();
    for name in UNSAFE_PROGRAMS {
        if parsed.programs.contains_key(name) {
            present.push(name);
        } else {
            absent.push(name);
        }
    }
    for (name, _) in FEATURE_POLICY_MAPS {
        if parsed.maps.contains_key(name) {
            present.push(name);
        } else {
            absent.push(name);
        }
    }
    if absent.is_empty() {
        Ok(true)
    } else if present.is_empty() {
        Ok(false)
    } else {
        Err(FlavorProbeError::new(format!(
            "half-wired embedded object (unsafe markers present: {}, absent: {})",
            present.join(","),
            absent.join(",")
        )))
    }
}

/// Probe the flavor of one Detailed object's bytes: parse, then derive
/// stubbed-vs-wired capture and unsafe-decoder presence from the bytes.
/// Unparseable bytes and missing, ambiguous or half-wired evidence are
/// errors (a refusal), never a panic.
pub(crate) fn embedded_flavor_from_bytes(
    object: &[u8],
) -> Result<EmbeddedFlavor, FlavorProbeError> {
    let parsed = aya_obj::Object::parse(object).map_err(|error| {
        FlavorProbeError::new(format!("embedded Detailed object does not parse: {error}"))
    })?;
    let unsafe_present = probed_unsafe_is_present(&parsed)?;
    let stubbed = probed_capture_is_stubbed(parsed)?;
    Ok(EmbeddedFlavor {
        stubbed,
        unsafe_present,
    })
}

pub(in crate::attach) static EMBEDDED_FLAVOR: OnceLock<Result<EmbeddedFlavor, FlavorProbeError>> =
    OnceLock::new();

/// The embedded Detailed object's flavor, parsed once per process and cached.
/// Test builds honor a held override first (see
/// [`hold_embedded_flavor_for_test`]); every other read shares the cache.
pub(crate) fn embedded_flavor() -> Result<EmbeddedFlavor, FlavorProbeError> {
    #[cfg(test)]
    if let Some(overridden) = test_flavor_override() {
        return overridden;
    }
    EMBEDDED_FLAVOR
        .get_or_init(|| embedded_flavor_from_bytes(crate::EBPF_OBJECT))
        .clone()
}

/// The probed flavor must match the build features: a stale or mismatched
/// embedded object refuses with one plain message naming both values.
/// Pure over its argument so tests plant flavors without touching bytes.
pub(crate) fn check_flavor_against_build(probed: EmbeddedFlavor) -> Result<EmbeddedFlavor> {
    let expect_stubbed = cfg!(feature = "stub-object-attributes");
    if probed.stubbed != expect_stubbed {
        let (expected, actual) = if expect_stubbed {
            ("stubbed (P0)", "wired (FULL)")
        } else {
            ("FULL", "stubbed (P0)")
        };
        bail!(
            "embedded BPF object flavor mismatch: build expects {expected} object-attribute capture, embedded bytes are {actual} (stale or mismatched embedded object; rebuild p11scope from a clean target directory)"
        );
    }
    let expect_unsafe = cfg!(feature = "unsafe-unvalidated-metadata");
    if probed.unsafe_present != expect_unsafe {
        let (expected, actual) = if expect_unsafe {
            ("with", "lack")
        } else {
            ("without", "contain")
        };
        bail!(
            "embedded BPF object flavor mismatch: build was compiled {expected} unsafe-unvalidated-metadata, embedded bytes {actual} its decoders (stale or mismatched embedded object; rebuild p11scope from a clean target directory)"
        );
    }
    Ok(probed)
}

/// The cached probed flavor, refused unless it matches the build features.
/// Missing, ambiguous or half-wired evidence refuses here, before any
/// attach or load.
pub(crate) fn checked_embedded_flavor() -> Result<EmbeddedFlavor> {
    match embedded_flavor() {
        Ok(probed) => check_flavor_against_build(probed),
        Err(error) => bail!(
            "cannot determine embedded BPF object flavor: {} (stale or mismatched embedded object; rebuild p11scope from a clean target directory)",
            error.reason()
        ),
    }
}

/// Flavor of one embedded counter bank object, from its parsed bytes.
/// Counter flavors never take the stub or unsafe features, so unsafe
/// decoders present (or half-wired evidence) refuse with the mode named.
/// Only the unsafe dimension is probed — the Detailed stub probe needs
/// the return adapter, which bank objects do not carry — while FULL is
/// the build-construction fact (counter objects are identical across
/// FULL, P0 and unsafe builds) and counter sessions never publish
/// object facts.
pub(crate) fn counter_flavor_from_parsed(
    mode: CounterMode,
    parsed: &aya_obj::Object,
) -> Result<EmbeddedFlavor> {
    match probed_unsafe_is_present(parsed) {
        Ok(false) => Ok(EmbeddedFlavor {
            stubbed: false,
            unsafe_present: false,
        }),
        Ok(true) => bail!(
            "counter BPF object flavor mismatch for --counter-mode {}: embedded bytes contain unsafe-unvalidated-metadata decoders, which counter objects never take (stale or mismatched embedded object; rebuild p11scope from a clean target directory)",
            mode.name()
        ),
        Err(error) => bail!(
            "cannot determine counter BPF object flavor for --counter-mode {}: {} (stale or mismatched embedded object; rebuild p11scope from a clean target directory)",
            mode.name(),
            error.reason()
        ),
    }
}

/// Flavor of one embedded counter bank object, from its bytes: parse,
/// then [`counter_flavor_from_parsed`]. Unparseable bytes refuse with
/// the mode named.
pub(crate) fn checked_counter_flavor(mode: CounterMode, object: &[u8]) -> Result<EmbeddedFlavor> {
    let parsed = aya_obj::Object::parse(object).map_err(|error| {
        anyhow!(
            "cannot determine counter BPF object flavor for --counter-mode {}: {error:#} (stale or mismatched embedded object; rebuild p11scope from a clean target directory)",
            mode.name()
        )
    })?;
    counter_flavor_from_parsed(mode, &parsed)
}
