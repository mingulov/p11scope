//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/loader.rs

use super::*;

pub(in crate::discovery::engine) const MAX_PROGRAM_HEADER_TABLE_BYTES: usize = 64 * 1024;

pub(in crate::discovery::engine) const MAX_INTERPRETER_BYTES: usize = 4096;

pub(in crate::discovery::engine) fn read_exact_at(
    file: &std::fs::File,
    bytes: &mut [u8],
    offset: u64,
) -> std::result::Result<(), String> {
    let mut done = 0usize;
    while done < bytes.len() {
        let at = offset
            .checked_add(done as u64)
            .ok_or_else(|| "bounded ELF read offset overflowed".to_string())?;
        let read = file
            .read_at(&mut bytes[done..], at)
            .map_err(|error| format!("bounded ELF pread failed: {error}"))?;
        if read == 0 {
            return Err("bounded ELF pread ended before the requested bytes".into());
        }
        done += read;
    }
    Ok(())
}

pub(in crate::discovery::engine) fn little_u32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes.try_into().expect("a four-byte ELF field"))
}

pub(in crate::discovery::engine) fn little_u64(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes.try_into().expect("an eight-byte ELF field"))
}

pub(in crate::discovery::engine) fn read_bounded_interpreter(
    file: &std::fs::File,
    size: u64,
) -> std::result::Result<(Option<PathBuf>, ElfAbi), String> {
    let mut ident = [0u8; 16];
    read_exact_at(file, &mut ident, 0)?;
    let (abi, header_bytes, program_bytes, machine) = match ident[4] {
        1 => (ElfAbi::Ilp32, 52, 32, 3),
        2 => (ElfAbi::Lp64, 64, 56, 62),
        _ => return Err("retained executable has an unsupported ELF class".into()),
    };
    let mut header = vec![0u8; header_bytes];
    read_exact_at(file, &mut header, 0)?;
    if &header[..4] != b"\x7fELF"
        || header[5] != 1
        || header[6] != 1
        || !matches!(little_u16(&header[16..18]), 2 | 3)
        || little_u16(&header[18..20]) != machine
        || little_u32(&header[20..24]) != 1
    {
        return Err("retained executable is not a supported conventional x86 ELF".into());
    }
    let (table_offset, ehsize_at, phentsize_at, phnum_at) = match abi {
        ElfAbi::Lp64 => (little_u64(&header[32..40]), 52, 54, 56),
        ElfAbi::Ilp32 => (u64::from(little_u32(&header[28..32])), 40, 42, 44),
    };
    if little_u16(&header[ehsize_at..ehsize_at + 2]) as usize != header_bytes
        || little_u16(&header[phentsize_at..phentsize_at + 2]) as usize != program_bytes
    {
        return Err("retained executable has a noncanonical program-header layout".into());
    }
    let count = little_u16(&header[phnum_at..phnum_at + 2]);
    if count == 0 || count == 0xffff {
        return Err("retained executable has no bounded ordinary program-header table".into());
    }
    let table_len = usize::from(count)
        .checked_mul(program_bytes)
        .filter(|length| *length <= MAX_PROGRAM_HEADER_TABLE_BYTES)
        .ok_or_else(|| "retained executable program-header table is too large".to_string())?;
    table_offset
        .checked_add(table_len as u64)
        .filter(|end| *end <= size)
        .ok_or_else(|| "retained executable program-header table is out of bounds".to_string())?;
    let mut table = vec![0u8; table_len];
    read_exact_at(file, &mut table, table_offset)?;

    let mut interpreter = None;
    for program in table.chunks_exact(program_bytes) {
        if little_u32(&program[..4]) != 3 {
            continue;
        }
        if interpreter.is_some() {
            return Err("retained executable has more than one PT_INTERP".into());
        }
        let (offset, length) = match abi {
            ElfAbi::Lp64 => (
                little_u64(&program[8..16]),
                little_u64(&program[32..40])
                    .try_into()
                    .map_err(|_| "PT_INTERP length does not fit usize".to_string())?,
            ),
            ElfAbi::Ilp32 => (
                u64::from(little_u32(&program[4..8])),
                little_u32(&program[16..20]) as usize,
            ),
        };
        if !(2..=MAX_INTERPRETER_BYTES).contains(&length) {
            return Err("PT_INTERP length is outside the bounded range".into());
        }
        offset
            .checked_add(length as u64)
            .filter(|end| *end <= size)
            .ok_or_else(|| "PT_INTERP range is out of bounds".to_string())?;
        let mut bytes = vec![0u8; length];
        read_exact_at(file, &mut bytes, offset)?;
        let Some(path) = bytes.strip_suffix(&[0]) else {
            return Err("PT_INTERP is not terminated by one trailing NUL".into());
        };
        if path.is_empty() || path.contains(&0) || path[0] != b'/' {
            return Err("PT_INTERP is not one nonempty absolute path".into());
        }
        interpreter = Some(PathBuf::from(std::ffi::OsStr::from_bytes(path)));
    }
    Ok((interpreter, abi))
}

/// One dynamic loader file's arming facts: reused from an earlier completed
/// arm when the opened file still has the same `st_dev` and pin, otherwise
/// read from the file under the capture budget exactly as before. Returns the
/// key alongside freshly read facts whose pin held across the read, so the
/// caller can retain them once its arm commits; a reuse returns `None`.
pub(in crate::discovery::engine) fn loader_elf_facts(
    file: &std::fs::File,
    budget: &mut CaptureWorkBudget,
) -> std::result::Result<(LoaderElfFacts, Option<LoaderFactsKey>), String> {
    let key = LoaderFactsKey {
        device: file
            .metadata()
            .map_err(|error| format!("metadata failed: {error}"))?
            .dev(),
        pin: pin_of(file)?,
    };
    // Nothing is read for this hit, but the file may have changed since the
    // key was taken; only the still-unchanged file may reuse the facts.
    if let Some(facts) = budget
        .loader_elf_facts_for(&key)
        .filter(|_| pin_of(file).is_ok_and(|after| after == key.pin))
    {
        return Ok((facts, None));
    }
    let snapshot = read_elf_snapshot(file, budget)?;
    let facts = LoaderElfFacts {
        abi: snapshot.abi(),
        hook: snapshot
            .defined_symbol("_dl_debug_state")
            .map(|hook| hook.filter(|hook| snapshot.is_executable_offset(hook.file_offset))),
        state_address: loader_state_address(&snapshot),
    };
    let stable = pin_of(file).is_ok_and(|after| after == key.pin);
    Ok((facts, stable.then_some(key)))
}

pub(in crate::discovery::engine) const NO_EXECUTABLE_MAPPING_REASON: &str =
    "retained executable has no usable executable mapping";

pub(in crate::discovery::engine) const NO_LOADER_MAPPING_REASON: &str =
    "PT_INTERP has no usable executable loader mapping";

pub(in crate::discovery::engine) fn executable_map_snapshot(
    maps: &MapIndex<'_>,
    identity: ObjectKey,
    budget: &mut CaptureWorkBudget,
) -> std::result::Result<Vec<(MapEntry, PathBuf)>, String> {
    let mut mappings = Vec::new();
    for mapping in maps.entries() {
        budget.spend(1)?;
        if mapping.permissions[2] != b'x' || ObjectKey::of(mapping) != identity {
            continue;
        }
        budget.spend(1)?;
        if let Some(path) = usable_path(maps, mapping) {
            mappings.push((mapping.clone(), path));
        }
    }
    if mappings.is_empty() {
        return Err(NO_EXECUTABLE_MAPPING_REASON.into());
    }
    Ok(mappings)
}

pub(in crate::discovery::engine) fn loader_map_snapshot(
    maps: &MapIndex<'_>,
    identity: ObjectKey,
    budget: &mut CaptureWorkBudget,
) -> std::result::Result<(PathBuf, Vec<MapEntry>), String> {
    let mut by_path: BTreeMap<PathBuf, Vec<MapEntry>> = BTreeMap::new();
    for mapping in maps.entries() {
        budget.spend(1)?;
        if mapping.permissions[2] != b'x' || ObjectKey::of(mapping) != identity {
            continue;
        }
        budget.spend(1)?;
        if let Some(path) = usable_path(maps, mapping) {
            by_path.entry(path).or_default().push(mapping.clone());
        }
    }
    let mut by_path = by_path.into_iter();
    let Some(loader) = by_path.next() else {
        return Err(NO_LOADER_MAPPING_REASON.into());
    };
    if by_path.next().is_some() {
        return Err("PT_INTERP mapping identity has more than one usable path".into());
    }
    Ok(loader)
}

/// The executable snapshot for one retained fd: on pre-6.8 kernels an
/// overlayfs fd's own key finds no mapping (maps prints the backing device),
/// so retry once on the key the kernel renders for this exact fd. Any other
/// error — budget, ambiguity — keeps today's outcome unchanged.
pub(in crate::discovery::engine) fn executable_snapshot_for_fd(
    maps: &MapIndex<'_>,
    file: &std::fs::File,
    fd_key: ObjectKey,
    budget: &mut CaptureWorkBudget,
    probe: &impl SelfMappingProbe,
) -> std::result::Result<Vec<(MapEntry, PathBuf)>, String> {
    match executable_map_snapshot(maps, fd_key, budget) {
        Err(error) if error == NO_EXECUTABLE_MAPPING_REASON => {
            match self_mapped_fallback_key(file, fd_key, budget, probe) {
                Some(probed) => executable_map_snapshot(maps, probed, budget),
                None => Err(error),
            }
        }
        outcome => outcome,
    }
}

/// The loader snapshot for one retained fd: the same overlay fallback as
/// [`executable_snapshot_for_fd`].
pub(in crate::discovery::engine) fn loader_snapshot_for_fd(
    maps: &MapIndex<'_>,
    file: &std::fs::File,
    fd_key: ObjectKey,
    budget: &mut CaptureWorkBudget,
    probe: &impl SelfMappingProbe,
) -> std::result::Result<(PathBuf, Vec<MapEntry>), String> {
    match loader_map_snapshot(maps, fd_key, budget) {
        Err(error) if error == NO_LOADER_MAPPING_REASON => {
            match self_mapped_fallback_key(file, fd_key, budget, probe) {
                Some(probed) => loader_map_snapshot(maps, probed, budget),
                None => Err(error),
            }
        }
        outcome => outcome,
    }
}
