//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/discover/src/discover.rs

use super::*;

pub(super) struct ProcessMemory(pub(super) File);

impl ProcessMemory {
    pub(super) fn open() -> Result<Self, String> {
        File::open("/proc/self/mem")
            .map(Self)
            .map_err(|e| format!("/proc/self/mem: {e}"))
    }

    pub(super) fn read_exact(&self, address: usize, len: usize) -> Result<Vec<u8>, String> {
        let mut bytes = vec![0; len];
        let mut done = 0;
        while done < len {
            let at = address
                .checked_add(done)
                .ok_or_else(|| "provider pointer arithmetic overflow".to_string())?;
            let read = self
                .0
                .read_at(&mut bytes[done..], at as u64)
                .map_err(|e| format!("pread at 0x{at:x}: {e}"))?;
            if read == 0 {
                return Err(format!(
                    "short pread at 0x{address:x}: read {done} of {len} bytes"
                ));
            }
            done += read;
        }
        Ok(bytes)
    }
}

#[derive(Debug, Clone)]
pub(super) struct NameRead {
    pub(super) raw: Option<Vec<u8>>,
    pub(super) lossy: Option<String>,
    pub(super) error: Option<String>,
}

/// A NUL-terminated name of at most [`INTERFACE_NAME_CAP`] bytes, read only
/// inside the readable provider mapping that contains `address`. A pointer
/// outside a readable mapping, or inside a readable mapping that is not the
/// provider's own, is refused without a read, and a name without an
/// in-mapping NUL is unreadable. The provider key is the validated loaded
/// module key, so a hostile name pointer cannot cause a read from stack,
/// environment or unrelated mappings. Bytes the provider itself placed in
/// its own file mapping, writable segments included, are provider data:
/// the scope rule is where the observer reads, not what the provider wrote.
pub(super) fn read_name(
    memory: &ProcessMemory,
    maps: &maps::MapIndex<'_>,
    module_key: ObjectKey,
    address: usize,
) -> NameRead {
    if address == 0 {
        return NameRead {
            raw: None,
            lossy: None,
            error: Some("null name pointer".into()),
        };
    }

    let Some(mapping) = maps.containing(address as u64) else {
        return NameRead {
            raw: None,
            lossy: None,
            error: Some("name pointer outside any mapping".into()),
        };
    };
    if mapping.permissions[0] != b'r' {
        return NameRead {
            raw: None,
            lossy: None,
            error: Some("name pointer in a non-readable mapping".into()),
        };
    }
    let provider = match maps.resolve(address as u64) {
        maps::Resolved::File { device, inode, .. } => ObjectKey { device, inode } == module_key,
        _ => false,
    };
    if !provider {
        return NameRead {
            raw: None,
            lossy: None,
            error: Some("name pointer outside the provider mappings".into()),
        };
    }
    let mapping_bytes = mapping.end - address as u64;
    let limit = mapping_bytes.min(INTERFACE_NAME_CAP as u64) as usize;

    let mut raw = Vec::with_capacity(limit);
    while raw.len() < limit {
        let mut chunk = [0u8; 32];
        let want = chunk.len().min(limit - raw.len());
        let Some(at) = address.checked_add(raw.len()) else {
            return NameRead {
                raw: (!raw.is_empty()).then_some(raw),
                lossy: None,
                error: Some("name pointer arithmetic overflow".into()),
            };
        };
        let read = match memory.0.read_at(&mut chunk[..want], at as u64) {
            Ok(0) => {
                return NameRead {
                    raw: (!raw.is_empty()).then_some(raw),
                    lossy: None,
                    error: Some("short name pread".into()),
                };
            }
            Ok(read) => read,
            Err(error) => {
                return NameRead {
                    raw: (!raw.is_empty()).then_some(raw),
                    lossy: None,
                    error: Some(format!("name pread failed: {error}")),
                };
            }
        };
        if let Some(nul) = chunk[..read].iter().position(|byte| *byte == 0) {
            raw.extend_from_slice(&chunk[..nul]);
            let lossy = String::from_utf8_lossy(&raw).into_owned();
            return NameRead {
                raw: Some(raw),
                lossy: Some(lossy),
                error: None,
            };
        }
        raw.extend_from_slice(&chunk[..read]);
    }

    NameRead {
        raw: (!raw.is_empty()).then_some(raw),
        lossy: None,
        error: Some(if limit < INTERFACE_NAME_CAP {
            "unterminated interface name at readable mapping end".into()
        } else {
            format!("overlong interface name (cap {INTERFACE_NAME_CAP} bytes)")
        }),
    }
}

pub(super) fn read_version(
    memory: &ProcessMemory,
    address: usize,
) -> Result<cryptoki_sys::CK_VERSION, String> {
    if address == 0 {
        return Err("null function-list pointer".into());
    }
    let bytes = memory.read_exact(address, 2)?;
    Ok(cryptoki_sys::CK_VERSION {
        major: bytes[0],
        minor: bytes[1],
    })
}

pub(super) struct TableSnapshot {
    pub(super) walk: WalkOutcome,
    pub(super) values: Vec<(&'static str, usize)>,
}

pub(super) fn snapshot_table(memory: &ProcessMemory, base: usize, set: TableSet) -> TableSnapshot {
    let (walk, spans) = match set {
        TableSet::Walk(spans) => (WalkOutcome::Full, spans),
        TableSet::WalkKnownPrefix(spans) => (WalkOutcome::KnownPrefix, spans),
        TableSet::Refuse => {
            return TableSnapshot {
                walk: WalkOutcome::Refused,
                values: vec![],
            };
        }
    };
    let width = std::mem::size_of::<usize>();
    let mut values = Vec::new();
    for field in spans.iter().flat_map(|span| span.fields()) {
        // A failed word ends the contiguous inventory. Earlier complete words,
        // including observed NULLs and unusable targets, retain their ordinals.
        let bytes = base
            .checked_add(field.offset)
            .ok_or_else(|| "provider pointer arithmetic overflow".to_string())
            .and_then(|address| memory.read_exact(address, width));
        match bytes {
            Ok(bytes) => {
                let mut raw = [0u8; std::mem::size_of::<usize>()];
                raw.copy_from_slice(&bytes);
                values.push((field.name, usize::from_ne_bytes(raw)));
            }
            Err(_) => {
                // The read error carries the helper's raw address and errno;
                // the diagnostic keeps only fixed text, the failed field and
                // the retained ordinal count, like the selection tables.
                return TableSnapshot {
                    walk: WalkOutcome::Unreadable {
                        detail: format!(
                            "{} unreadable after {} complete function words",
                            field.name,
                            values.len()
                        ),
                    },
                    values,
                };
            }
        }
    }
    TableSnapshot { walk, values }
}
