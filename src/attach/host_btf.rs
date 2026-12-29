//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Process-wide cache of the original and parsed host vmlinux BTF plus two
//! facts derived from it: the pidfd-iterator selector, and whether a
//! uprobe-multi link remembers the file that it hooks.
//!
//! `aya::Btf::from_sys_fs` re-reads and re-parses the ~7MB
//! `/sys/kernel/btf/vmlinux` blob on every call (tens of milliseconds),
//! which alone can exhaust a 25ms native-query job budget when paid per
//! query; the `bpf_iter_attach_task` name lookup is a second linear scan.
//! The running kernel's vmlinux BTF is immutable, so one process-wide
//! parse serves every native query. Original bytes stay with that parse:
//! Aya's serialization does not preserve extended headers or section gaps,
//! so raw prototype checks must borrow the bytes that were actually parsed.
//! The existing Inventory and Session
//! preparations already require BTF and now populate this cache, so the
//! parse and lookup complete before any budgeted job tick; per-tick
//! queries borrow the cached facts without cloning or re-scanning.
//! Absence/parse failure is cached as an error and every consumer fails
//! closed exactly as before; a load failure is never coerced into a
//! `false` selector (a successful parse with an absent selector keeps the
//! current bounded fallback). Forked children never touch this cache
//! before exec: the pre-exec path stays syscall-only, and the cache is
//! initialized only in observer preparation.
//!
//! Hermeticity: no test substitutes host BTF (the loader fixes the sysfs
//! path), so the cache cannot shadow a fixture. The tests below drive
//! local cells with injected loaders and never touch the production cell.

pub(crate) mod decode;
pub(in crate::attach) mod proto;

#[cfg(test)]
use std::error::Error as _;
use std::sync::{Arc, OnceLock};

/// Selector probe shared by the baseline and bootstrap iterators.
const PIDFD_SELECTOR_TYPE: &str = "bpf_iter_attach_task";

/// The cached host BTF facts: the shared parse plus the derived selector probe.
#[derive(Debug)]
pub(crate) struct HostBtf {
    raw: Vec<u8>,
    btf: aya::Btf,
    pidfd_selector: bool,
    links_keep_their_file: bool,
}

impl HostBtf {
    pub(crate) fn btf(&self) -> &aya::Btf {
        &self.btf
    }

    /// Bind raw checks to the same parse used for hook relocation/loading.
    pub(crate) fn original_bytes_for(&self, btf: &aya::Btf) -> Option<&[u8]> {
        std::ptr::eq(&self.btf, btf).then_some(self.raw.as_slice())
    }

    pub(crate) fn supports_pidfd_iter_selector(&self) -> bool {
        self.pidfd_selector
    }
}

/// Owned snapshot of the `aya::BtfError` captured at load time. It shares the
/// original error, so Display/Debug renderings and the `source()` chain below
/// the BTF level (e.g. the `io::Error` under `FileError`) read exactly as the
/// uncached refusal: `{error:#}` chains and errno traversal are unchanged.
/// The snapshot is its own type: `downcast_ref::<aya::BtfError>()` does not
/// resolve through it.
#[derive(Clone)]
pub(crate) struct CachedError {
    inner: Arc<aya::BtfError>,
}

impl CachedError {
    fn capture(error: aya::BtfError) -> Self {
        Self {
            inner: Arc::new(error),
        }
    }
}

impl std::fmt::Display for CachedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.inner, f)
    }
}

impl std::fmt::Debug for CachedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(&self.inner, f)
    }
}

impl std::error::Error for CachedError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.inner.source()
    }
}

static HOST_BTF: OnceLock<Result<HostBtf, CachedError>> = OnceLock::new();

fn load(read_btf: impl FnOnce() -> Result<Vec<u8>, aya::BtfError>) -> Result<HostBtf, CachedError> {
    let raw = read_btf().map_err(CachedError::capture)?;
    let btf = aya::Btf::parse(&raw, aya::Endianness::default()).map_err(CachedError::capture)?;
    let pidfd_selector = btf
        .id_by_type_name_kind(PIDFD_SELECTOR_TYPE, aya_obj::btf::BtfKind::Func)
        .is_ok();
    let links_keep_their_file = has_member(&raw, b"bpf_uprobe", b"uprobe");
    Ok(HostBtf {
        raw,
        btf,
        pidfd_selector,
        links_keep_their_file,
    })
}

/// Whether `struct name` has the member. False when that cannot be read.
fn has_member(raw: &[u8], name: &[u8], member: &[u8]) -> bool {
    decode::each_type(raw, |kind, found, record, strings| {
        if kind != decode::BTF_KIND_STRUCT || found != name {
            return Ok(false);
        }
        // Three words each: name, type, offset.
        for at in (12..record.len()).step_by(12) {
            if decode::string(strings, decode::u32_at(record, at))? == member {
                return Ok(true);
            }
        }
        Ok(false)
    })
    .unwrap_or(false)
}

/// Tells the maker of uprobe-multi links whether those of this kernel remember
/// the file that they hook. Those that do have it in the kernel's `struct
/// bpf_uprobe`; the others look it up again when they are closed (see
/// `scopekit_uprobe_multi::is_unsafe_to_link`). No version number says it:
/// distributions carry changes back. Whoever hooks asks here before.
pub(crate) fn tell_whether_links_keep_their_file() {
    static TOLD: std::sync::Once = std::sync::Once::new();
    TOLD.call_once(|| {
        let they_do = shared().is_ok_and(|host| host.links_keep_their_file);
        scopekit_uprobe_multi::links_keep_their_file(they_do);
    });
}

/// Fill a cell on first use. Crate-visible so the witness sharing
/// seams (overlay, pre-arm) can pin their deny mapping against local
/// fixture cells; production always uses [`shared`].
pub(crate) fn cached(
    cell: &OnceLock<Result<HostBtf, CachedError>>,
    read_btf: impl FnOnce() -> Result<Vec<u8>, aya::BtfError>,
) -> Result<&HostBtf, CachedError> {
    cell.get_or_init(|| load(read_btf))
        .as_ref()
        .map_err(|error| error.clone())
}

fn read_btf(path: &std::path::Path) -> Result<Vec<u8>, aya::BtfError> {
    std::fs::read(path).map_err(|error| aya::BtfError::FileError {
        path: path.to_owned(),
        error,
    })
}

/// The process-wide host BTF facts, parsed and probed once. Jobs borrow the
/// result: no per-query clone of the parse and no repeated name lookup.
pub(crate) fn shared() -> Result<&'static HostBtf, CachedError> {
    cached(&HOST_BTF, || {
        read_btf(std::path::Path::new(super::identity_iter::VMLINUX_BTF_PATH))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Minimal byte-built BTF blob: INT id 1 plus, when asked, the FUNC id 2
    /// the selector probe looks for. Pure synthetic bytes; no sysfs read.
    fn fixture_blob(with_selector: bool) -> Vec<u8> {
        fn intern(strings: &mut Vec<u8>, text: &str) -> u32 {
            let offset = strings.len() as u32;
            strings.extend_from_slice(text.as_bytes());
            strings.push(0);
            offset
        }
        fn header(types: &mut Vec<u8>, name_off: u32, kind: u32, vlen: u32, size_or_type: u32) {
            types.extend_from_slice(&name_off.to_le_bytes());
            types.extend_from_slice(&((kind << 24) | vlen).to_le_bytes());
            types.extend_from_slice(&size_or_type.to_le_bytes());
        }
        let mut types = Vec::new();
        let mut strings = vec![0u8];
        header(&mut types, intern(&mut strings, "unsigned int"), 1, 0, 4);
        types.extend_from_slice(&0x0100_0020u32.to_le_bytes());
        if with_selector {
            header(
                &mut types,
                intern(&mut strings, PIDFD_SELECTOR_TYPE),
                12,
                0,
                1,
            );
        }
        let mut out = Vec::new();
        out.extend_from_slice(&0xE_B9Fu16.to_le_bytes());
        out.extend_from_slice(&[0x01, 0x00]);
        out.extend_from_slice(&24u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(types.len() as u32).to_le_bytes());
        out.extend_from_slice(&(types.len() as u32).to_le_bytes());
        out.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        out.extend_from_slice(&types);
        out.extend_from_slice(&strings);
        out
    }

    /// A blob with one `struct bpf_uprobe`.
    fn blob_with_struct(members: &[&str]) -> Vec<u8> {
        let mut strings = b"\0bpf_uprobe\0".to_vec();
        let mut types = Vec::new();
        let mut words = vec![1, (4 << 24) | members.len() as u32, 8];
        for member in members {
            words.extend([strings.len() as u32, 0, 0]);
            strings.extend(member.bytes().chain([0]));
        }
        types.extend(words.into_iter().flat_map(u32::to_le_bytes));
        let sizes = [24, 0, types.len(), types.len(), strings.len()];
        let mut blob = vec![0x9f, 0xeb, 1, 0];
        blob.extend(sizes.into_iter().flat_map(|it| (it as u32).to_le_bytes()));
        [blob, types, strings].concat()
    }

    #[test]
    fn a_link_keeps_its_file_only_where_its_struct_has_a_place_for_it() {
        let keeps = |blob: &[u8]| has_member(blob, b"bpf_uprobe", b"uprobe");
        // Linux 6.12, and 6.6 with RHEL 9.
        assert!(keeps(&blob_with_struct(&["link", "offset", "uprobe"])));
        assert!(!keeps(&blob_with_struct(&["link", "offset", "consumer"])));
        assert!(!keeps(&fixture_blob(true)), "no such struct");
        assert!(!keeps(b"no BTF at all"));
    }

    fn parse_fixture(with_selector: bool) -> Result<aya::Btf, aya::BtfError> {
        aya::Btf::parse(&fixture_blob(with_selector), aya::Endianness::default())
    }

    #[test]
    fn local_cell_parses_success_once_and_shares_one_allocation() {
        let cell = OnceLock::new();
        let calls = AtomicUsize::new(0);
        let raw = fixture_blob(true);
        let raw_allocation = raw.as_ptr();
        let loader = || {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(raw)
        };
        let first = cached(&cell, loader).expect("byte fixture parses");
        let original = first.original_bytes_for(first.btf()).unwrap();
        assert_eq!(original, fixture_blob(true));
        assert_eq!(
            original.as_ptr(),
            raw_allocation,
            "retain the original read"
        );
        let foreign = parse_fixture(true).unwrap();
        assert!(first.original_bytes_for(&foreign).is_none());
        assert!(first.supports_pidfd_iter_selector());
        assert!(
            first
                .btf()
                .id_by_type_name_kind(PIDFD_SELECTOR_TYPE, aya_obj::btf::BtfKind::Func)
                .is_ok()
        );
        let loader = || {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(fixture_blob(true))
        };
        let second = cached(&cell, loader).expect("cached facts repeat");
        assert_eq!(calls.load(Ordering::SeqCst), 1, "one parse per cell");
        assert!(std::ptr::eq(first, second), "one shared allocation");
    }

    #[test]
    fn local_cell_reports_absent_selector_without_failing() {
        let fresh = parse_fixture(false).expect("byte fixture parses");
        assert!(
            fresh
                .id_by_type_name_kind(PIDFD_SELECTOR_TYPE, aya_obj::btf::BtfKind::Func)
                .is_err()
        );
        let cell = OnceLock::new();
        let host = cached(&cell, || Ok(fixture_blob(false))).expect("parse succeeds");
        assert!(!host.supports_pidfd_iter_selector());
    }

    #[test]
    fn local_cell_caches_absence_and_never_reloads() {
        fn missing() -> Result<Vec<u8>, aya::BtfError> {
            read_btf(std::path::Path::new("/nonexistent-p11scope-host-btf"))
        }
        missing().expect_err("the absence loader must fail");
        let cell = OnceLock::new();
        let calls = AtomicUsize::new(0);
        let loader = || {
            calls.fetch_add(1, Ordering::SeqCst);
            missing()
        };
        let first = match cached(&cell, loader) {
            Err(error) => error,
            Ok(_) => panic!("absence must fail closed"),
        };
        let loader = || {
            calls.fetch_add(1, Ordering::SeqCst);
            missing()
        };
        let second = match cached(&cell, loader) {
            Err(error) => error,
            Ok(_) => panic!("absence must fail closed"),
        };
        assert_eq!(calls.load(Ordering::SeqCst), 1, "one load per cell");
        assert!(Arc::ptr_eq(&first.inner, &second.inner));
        assert_eq!(first.to_string(), second.to_string());
        assert_eq!(format!("{first:?}"), format!("{second:?}"));
        let raw = missing().expect_err("the absence loader must fail");
        assert_eq!(first.to_string(), raw.to_string());
        assert_eq!(format!("{first:?}"), format!("{raw:?}"));
    }

    #[test]
    fn local_cell_caches_malformed_and_never_reloads() {
        fn malformed() -> Result<aya::Btf, aya::BtfError> {
            aya::Btf::parse(&[0x7Fu8; 64], aya::Endianness::default())
        }
        malformed().expect_err("the malformed loader must fail");
        let cell = OnceLock::new();
        let calls = AtomicUsize::new(0);
        let loader = || {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(vec![0x7f; 64])
        };
        let first = match cached(&cell, loader) {
            Err(error) => error,
            Ok(_) => panic!("malformed input must fail closed"),
        };
        let loader = || {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(vec![0x7f; 64])
        };
        let second = match cached(&cell, loader) {
            Err(error) => error,
            Ok(_) => panic!("malformed input must fail closed"),
        };
        assert_eq!(calls.load(Ordering::SeqCst), 1, "one load per cell");
        assert!(Arc::ptr_eq(&first.inner, &second.inner));
        assert_eq!(first.to_string(), second.to_string());
        assert_eq!(format!("{first:?}"), format!("{second:?}"));
        let raw = malformed().expect_err("the malformed loader must fail");
        assert_eq!(first.to_string(), raw.to_string());
        assert_eq!(format!("{first:?}"), format!("{raw:?}"));
    }

    #[test]
    fn cached_error_preserves_chain_rendering_and_errno() {
        fn missing() -> Result<aya::Btf, aya::BtfError> {
            aya::Btf::parse_file("/nonexistent-p11scope-host-btf", aya::Endianness::default())
        }
        let raw = missing().expect_err("the absence loader must fail");
        assert!(raw.source().is_some(), "the fixture must carry a source");
        let cell = OnceLock::new();
        let snapshot = match cached(&cell, || {
            read_btf(std::path::Path::new("/nonexistent-p11scope-host-btf"))
        }) {
            Err(error) => error,
            Ok(_) => panic!("absence must fail closed"),
        };
        // The contextual alternate rendering matches the uncached chain exactly.
        let uncached = anyhow::Error::new(raw).context("loading required vmlinux BTF");
        let cached = anyhow::Error::new(snapshot).context("loading required vmlinux BTF");
        assert_eq!(format!("{cached:#}"), format!("{uncached:#}"));
        let uncached_chain: Vec<String> = uncached.chain().map(ToString::to_string).collect();
        let cached_chain: Vec<String> = cached.chain().map(ToString::to_string).collect();
        assert_eq!(cached_chain, uncached_chain);
        assert!(
            cached_chain.len() > 2,
            "the chain must keep its source level"
        );
        // Errno traversal (the doctor `raw_errno` shape) reaches the same
        // `io::Error` on both paths.
        fn raw_errno(mut error: &(dyn std::error::Error + 'static)) -> Option<i32> {
            loop {
                if let Some(error) = error.downcast_ref::<std::io::Error>()
                    && error.raw_os_error().is_some()
                {
                    return error.raw_os_error();
                }
                error = error.source()?;
            }
        }
        fn io_kind(mut error: &(dyn std::error::Error + 'static)) -> Option<std::io::ErrorKind> {
            loop {
                if let Some(error) = error.downcast_ref::<std::io::Error>() {
                    return Some(error.kind());
                }
                error = error.source()?;
            }
        }
        let uncached_head = uncached.chain().next().expect("chain is nonempty");
        let cached_head = cached.chain().next().expect("chain is nonempty");
        assert_eq!(raw_errno(cached_head), raw_errno(uncached_head));
        assert_eq!(io_kind(cached_head), Some(std::io::ErrorKind::NotFound));
        assert_eq!(io_kind(uncached_head), Some(std::io::ErrorKind::NotFound));
    }

    #[test]
    fn concurrent_first_access_parses_once_and_shares_one_allocation() {
        use std::sync::Barrier;
        const WORKERS: usize = 8;
        let cell = OnceLock::new();
        let calls = AtomicUsize::new(0);
        let barrier = Barrier::new(WORKERS);
        std::thread::scope(|scope| {
            let mut workers = Vec::with_capacity(WORKERS);
            for _ in 0..WORKERS {
                workers.push(scope.spawn(|| {
                    barrier.wait();
                    let host = cached(&cell, || {
                        calls.fetch_add(1, Ordering::SeqCst);
                        Ok(fixture_blob(true))
                    })
                    .expect("byte fixture parses");
                    assert!(host.supports_pidfd_iter_selector());
                    std::ptr::from_ref(host) as usize
                }));
            }
            let mut addresses = Vec::with_capacity(WORKERS);
            for worker in workers {
                addresses.push(worker.join().expect("worker panicked"));
            }
            assert_eq!(calls.load(Ordering::SeqCst), 1, "one parse per cell");
            assert!(
                addresses.iter().all(|address| *address == addresses[0]),
                "one shared allocation"
            );
        });
    }
}
