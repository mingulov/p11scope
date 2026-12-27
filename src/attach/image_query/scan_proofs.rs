//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/attach/image_query.rs

use super::*;

use crate::discovery::caller_registry::ExeIdentity;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ImageQueryRefusal {
    Policy,
    Coverage,
    Custody,
    Deadline,
    Capacity,
    Exhausted,
    Stream,
    Unknown,
    Unstable,
    Empty,
    Fence,
    /// The absence seal found a confirmed watched-provider mapping:
    /// the interval is not provider-free.
    Present,
}

/// The finite names of the refusals, in the order they are declared: coverage
/// causes, gaps and stderr counts print these, and the per-reason counters
/// are indexed by `refusal as usize`.
pub(crate) const SCAN_REFUSAL_LABELS: [&str; 12] = [
    "policy",
    "coverage",
    "custody",
    "deadline",
    "capacity",
    "exhausted",
    "stream",
    "unknown",
    "unstable",
    "empty",
    "fence",
    "present",
];

impl ImageQueryRefusal {
    pub(crate) fn label(self) -> &'static str {
        SCAN_REFUSAL_LABELS[self as usize]
    }
}

/// Private map results; equality is meaningful only in the owning domain.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ImageQueryBatch {
    pub(super) domain: NativeDomainId,
    pub(super) images: BTreeMap<u64, ImageIdentity>,
}

impl ImageQueryBatch {
    pub(crate) fn domain(&self) -> NativeDomainId {
        self.domain
    }
    pub(crate) fn image(&self, cookie: u64) -> Option<ImageIdentity> {
        self.images.get(&cookie).copied()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CompleteEpochs {
    pub(crate) local: u64,
    pub(crate) global: u64,
    pub(crate) fault: u64,
    pub(crate) sticky: u64,
    pub(crate) record_flags: u64,
}

/// The receipt bracket's stale-bracket decision (the snapshot
/// receipt reader routes its final check through this): the two
/// epoch reads disagree, the bracketed images disagree, or the
/// after-query audit raised — epoch reads taken before that
/// raise cannot seal the receipt.
pub(crate) fn receipt_is_stale(
    first: &CompleteEpochs,
    second: &CompleteEpochs,
    before_image: ImageIdentity,
    after_image: ImageIdentity,
    after_raised: bool,
) -> bool {
    first != second || before_image != after_image || after_raised
}

/// Why the after-query extraction refused: the batch carries no
/// image for the receipt's cookie.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReceiptAfterError {
    UnknownImage,
}

/// The receipt bracket's after-query extraction: the queried
/// batch's image for the cookie and the query's raised flag,
/// forwarded exactly — the stale decision downstream consumes
/// the flag unchanged.
pub(crate) fn receipt_after_image(
    after_query: (ImageQueryBatch, bool),
    cookie: u64,
) -> Result<(ImageIdentity, bool), ReceiptAfterError> {
    let (after, after_raised) = after_query;
    let after_image = after.image(cookie).ok_or(ReceiptAfterError::UnknownImage)?;
    Ok((after_image, after_raised))
}

/// The receipt bracket's before-query extraction: the queried
/// batch's image for the cookie, forwarded exactly; a batch
/// without that image refuses Epoch.
pub(crate) fn receipt_before_image(
    before: &ImageQueryBatch,
    cookie: u64,
) -> Result<ImageIdentity, crate::semantic_capture::CurrentReceiptRefusal> {
    before
        .image(cookie)
        .ok_or(crate::semantic_capture::CurrentReceiptRefusal::Epoch)
}

/// One receipt epoch read: the epochs forward exactly; any read
/// failure refuses Audit.
pub(crate) fn receipt_epoch_read<E>(
    read: Result<CompleteEpochs, E>,
) -> Result<CompleteEpochs, crate::semantic_capture::CurrentReceiptRefusal> {
    read.map_err(|_| crate::semantic_capture::CurrentReceiptRefusal::Audit)
}

/// The receipt bracket's custody descriptor: forwarded exactly;
/// any failure refuses Custody.
pub(crate) fn receipt_pidfd<E, T>(
    fd: Result<T, E>,
) -> Result<T, crate::semantic_capture::CurrentReceiptRefusal> {
    fd.map_err(|_| crate::semantic_capture::CurrentReceiptRefusal::Custody)
}

/// The receipt read window: forwarded exactly; an unconstructible
/// window refuses Deadline.
pub(crate) fn receipt_window<E>(
    window: Result<ReadWindow, E>,
) -> Result<ReadWindow, crate::semantic_capture::CurrentReceiptRefusal> {
    window.map_err(|_| crate::semantic_capture::CurrentReceiptRefusal::Deadline)
}

/// Constructor remains private to the acquisition owner. Consumers must
/// compare the retained original fence against their still-current router.
pub(crate) struct ImageScanProof {
    pub(super) domain: NativeDomainId,
    pub(super) image: ImageIdentity,
    pub(super) program: Option<ExeIdentity>,
    pub(super) file_slot: u32,
    pub(super) epochs: CompleteEpochs,
    pub(super) ranges: Vec<MapRange>,
    pub(super) fence: u64,
}

impl ImageScanProof {
    pub(crate) fn domain(&self) -> NativeDomainId {
        self.domain
    }
    pub(crate) fn image(&self) -> ImageIdentity {
        self.image
    }
    pub(crate) fn file_slot(&self) -> u32 {
        self.file_slot
    }
    pub(crate) fn epochs(&self) -> CompleteEpochs {
        self.epochs
    }
    /// The program file of exactly this image: read between two queries that
    /// gave the same program-change number. `None` where it was unreadable.
    pub(crate) fn program(&self) -> Option<&ExeIdentity> {
        self.program.as_ref()
    }
    #[cfg(test)]
    pub(crate) fn with_program(mut self, program: Option<ExeIdentity>) -> Self {
        self.program = program;
        self
    }
    pub(crate) fn ranges(&self) -> &[MapRange] {
        &self.ranges
    }
    pub(crate) fn fence(&self) -> u64 {
        self.fence
    }
}

/// A sealed provider-free interval: a COMPLETE process-maps
/// enumeration (bracketed exactly like a positive scan: custody,
/// stable image, stable epochs, audits, fence) that contains ZERO
/// confirmed watched-provider mappings, plus the attach-cell
/// generation observed live inside the brackets (which ties the
/// enumeration to after that closure's publication). The negative
/// absence witness: distinct from the positive [`ImageScanProof`],
/// which cannot represent absence (the acquisition protocol refuses
/// empty positives). Constructor remains private to the acquisition
/// owner; only [`prove_absence_with`] seals one.
pub(crate) struct ImageAbsenceProof {
    pub(super) domain: NativeDomainId,
    pub(super) image: ImageIdentity,
    pub(super) file_slot: u32,
    pub(super) epochs: CompleteEpochs,
    pub(super) attach_generation: u64,
    #[cfg_attr(not(test), expect(dead_code, reason = "only the tests read it"))]
    pub(super) total_entries: usize,
    pub(super) fence: u64,
}

impl ImageAbsenceProof {
    pub(crate) fn domain(&self) -> NativeDomainId {
        self.domain
    }
    pub(crate) fn image(&self) -> ImageIdentity {
        self.image
    }
    pub(crate) fn file_slot(&self) -> u32 {
        self.file_slot
    }
    pub(crate) fn epochs(&self) -> CompleteEpochs {
        self.epochs
    }
    pub(crate) fn attach_generation(&self) -> u64 {
        self.attach_generation
    }
    #[cfg(test)]
    pub(crate) fn total_entries(&self) -> usize {
        self.total_entries
    }
    pub(crate) fn fence(&self) -> u64 {
        self.fence
    }
}

pub(super) trait ScanSource {
    fn budget(&self) -> Result<(), ImageQueryRefusal>;
    /// Audits continuity; `true` when this audit raised the fault era (a
    /// closing audit that raised invalidates the bracket's epoch reads).
    fn audit(&mut self) -> Result<bool, ImageQueryRefusal>;
    /// Queries the image; the flag reports whether the query's own
    /// internal audits raised the fault era (reads outside the query
    /// predate the raise, so the bracket must retry).
    fn query(&mut self) -> Result<(ImageIdentity, bool), ImageQueryRefusal>;
    fn epochs(&mut self) -> Result<CompleteEpochs, ImageQueryRefusal>;
    fn ranges(&mut self) -> Result<Vec<MapRange>, ImageQueryRefusal>;
    /// The program file the process runs, `None` where it is not known.
    fn program(&mut self) -> Option<ExeIdentity> {
        None
    }
    fn fence(&self, original: u64) -> bool;
}

/// The absence seal's I/O beneath the same bracket protocol: the
/// watched identity the enumeration must be free of, the complete
/// parsed maps entries, the live attach cell, and the per-candidate
/// map_files confirmation (mirroring the positive path exactly: a
/// colliding file's ranges drop, an unreadable identity refuses the
/// whole seal).
pub(super) trait AbsenceScanSource: ScanSource {
    fn watched_keys(&self) -> Vec<scopekit_procfs::maps::ObjectKey>;
    fn watched_identities(&self) -> Vec<crate::discovery::instances::MappedFileIdentity>;
    fn entries(&mut self) -> Result<Vec<scopekit_procfs::maps::MapEntry>, ImageQueryRefusal>;
    fn attach_generation(&mut self) -> Result<u64, ImageQueryRefusal>;
    fn confirm(
        &mut self,
        start: u64,
        end: u64,
    ) -> Result<crate::discovery::instances::MappedFileIdentity, ImageQueryRefusal>;
}

pub(super) fn scan_with(
    source: &mut impl ScanSource,
    domain: NativeDomainId,
    file_slot: u32,
    fence: u64,
) -> Result<ImageScanProof, ImageQueryRefusal> {
    for _ in 0..3 {
        source.budget()?;
        source.audit()?;
        let (image, query_raised) = source.query()?;
        if image.task_cookie == 0 {
            return Err(ImageQueryRefusal::Unknown);
        }
        let epochs = source.epochs()?;
        let mut ranges = source.ranges()?;
        let program = source.program();
        let after_epochs = source.epochs()?;
        let (after_image, after_query_raised) = source.query()?;
        // A closing audit that raised the fault era (new hook misses)
        // means the epochs above predate the raise: retry the bracket.
        // A query whose own internal audits raised invalidates the
        // reads outside it the same way.
        let raised = source.audit()?;
        source.budget()?;
        if !source.fence(fence) {
            return Err(ImageQueryRefusal::Fence);
        }
        if raised
            || query_raised
            || after_query_raised
            || image != after_image
            || epochs != after_epochs
        {
            continue;
        }
        if epochs.sticky != 0
            || epochs.record_flags != 0
            || [epochs.local, epochs.global, epochs.fault]
                .into_iter()
                .any(|cell| cell > u64::from(u32::MAX))
        {
            return Err(ImageQueryRefusal::Coverage);
        }
        if ranges.is_empty() {
            return Err(ImageQueryRefusal::Empty);
        }
        if ranges.len() > 16_384 {
            return Err(ImageQueryRefusal::Capacity);
        }
        ranges.sort();
        ranges.dedup();
        return Ok(ImageScanProof {
            domain,
            image,
            program,
            file_slot,
            epochs,
            ranges,
            fence,
        });
    }
    Err(ImageQueryRefusal::Unstable)
}

/// Seal one provider-free interval: the same bracket protocol as
/// [`scan_with`] (budget/audit, image query, epoch brackets, audits,
/// fence, stability, coverage) over a COMPLETE maps enumeration, then
/// the negative rule — zero CONFIRMED watched-provider mappings —
/// instead of the positive non-empty rule. Candidate selection
/// (`ranges_for` per watched key) and map_files confirmation are the
/// positive path's exact functions: a moved mapping (same identity,
/// disjoint addresses) still confirms, so an `mremap`'d provider
/// refuses here with [`ImageQueryRefusal::Present`]; a colliding
/// file's ranges drop; an unreadable identity refuses the whole seal.
/// The live attach cell read inside the brackets ties the enumeration
/// to after that closure's publication (the observer compares it to
/// the claimed closure). A deliberately separate mirror of
/// `scan_with`, not a shared flag: absence is a different statement,
/// and the positive seal stays byte-identical.
pub(super) fn prove_absence_with(
    source: &mut impl AbsenceScanSource,
    domain: NativeDomainId,
    file_slot: u32,
    fence: u64,
) -> Result<ImageAbsenceProof, ImageQueryRefusal> {
    for _ in 0..3 {
        source.budget()?;
        source.audit()?;
        let (image, query_raised) = source.query()?;
        if image.task_cookie == 0 {
            return Err(ImageQueryRefusal::Unknown);
        }
        let epochs = source.epochs()?;
        let entries = source.entries()?;
        let attach_generation = source.attach_generation()?;
        let after_epochs = source.epochs()?;
        let (after_image, after_query_raised) = source.query()?;
        // A closing audit that raised the fault era (new hook misses)
        // means the epochs above predate the raise: retry the bracket.
        // A query whose own internal audits raised invalidates the
        // reads outside it the same way.
        let raised = source.audit()?;
        source.budget()?;
        if !source.fence(fence) {
            return Err(ImageQueryRefusal::Fence);
        }
        if raised
            || query_raised
            || after_query_raised
            || image != after_image
            || epochs != after_epochs
        {
            continue;
        }
        if epochs.sticky != 0
            || epochs.record_flags != 0
            || [epochs.local, epochs.global, epochs.fault]
                .into_iter()
                .any(|cell| cell > u64::from(u32::MAX))
        {
            return Err(ImageQueryRefusal::Coverage);
        }
        // The enumeration itself must be complete and non-trivial: a
        // live process always maps something, so an empty listing is a
        // corrupt read, never a witness. (The ban on empty POSITIVES
        // is untouched: this type carries provider-freedom of a
        // complete scan, never an empty scan as absence.)
        if entries.is_empty() {
            return Err(ImageQueryRefusal::Stream);
        }
        if entries.len() > ABSENCE_MAPS_ROWS {
            return Err(ImageQueryRefusal::Capacity);
        }
        let mut candidates = Vec::new();
        for key in source.watched_keys() {
            let selected = crate::discovery::instances::ranges_for(
                &entries,
                key.device.major,
                key.device.minor,
                key.inode,
            );
            if candidates
                .len()
                .checked_add(selected.len())
                .is_none_or(|count| count > ABSENCE_MAPS_ROWS)
            {
                return Err(ImageQueryRefusal::Capacity);
            }
            candidates.extend(selected);
        }
        let confirmed = crate::discovery::instances::confirm_identity(
            candidates,
            &source.watched_identities(),
            |start, end| {
                source
                    .confirm(start, end)
                    .map_err(|refusal| format!("{refusal:?}"))
            },
        )
        .map_err(|_| ImageQueryRefusal::Custody)?;
        if !confirmed.is_empty() {
            return Err(ImageQueryRefusal::Present);
        }
        // N14: confirmation performed I/O after the maps snapshot —
        // a mapping can move while its old address is replaced by a
        // foreign file between the enumeration and its stat, which
        // drops the old candidate as foreign and manufactures a
        // provider-free interval from stale brackets. Close the
        // brackets AGAIN after every identity confirmation: the
        // sealed epochs/image must still be current and the audits,
        // budget and fence must still hold. Anything that moved
        // retries with a fresh enumeration; exhaustion refuses with
        // Unstable, never a stale seal. (A closure that advanced
        // during confirmation needs no re-read here: the sealed
        // attach cell then mismatches the live closure and the birth
        // refuses on generation.)
        let verify_epochs = source.epochs()?;
        let (verify_image, verify_query_raised) = source.query()?;
        let raised = source.audit()?;
        source.budget()?;
        if !source.fence(fence) {
            return Err(ImageQueryRefusal::Fence);
        }
        if raised || verify_query_raised || image != verify_image || epochs != verify_epochs {
            continue;
        }
        return Ok(ImageAbsenceProof {
            domain,
            image,
            file_slot,
            epochs,
            attach_generation,
            total_entries: entries.len(),
            fence,
        });
    }
    Err(ImageQueryRefusal::Unstable)
}

/// Script only the I/O beneath the owning acquisition protocol. Router
/// regressions still obtain their seal through all of `scan_with`'s checks;
/// they cannot construct a proof or replace its fence after acquisition.
#[cfg(test)]
pub(crate) fn acquire_test_scan(
    domain: NativeDomainId,
    image: ImageIdentity,
    file_slot: u32,
    epochs: CompleteEpochs,
    ranges: Vec<MapRange>,
    fence: u64,
) -> Result<ImageScanProof, ImageQueryRefusal> {
    struct Reads {
        image: ImageIdentity,
        epochs: CompleteEpochs,
        ranges: Vec<MapRange>,
        fence: u64,
    }
    impl ScanSource for Reads {
        fn budget(&self) -> Result<(), ImageQueryRefusal> {
            Ok(())
        }
        fn audit(&mut self) -> Result<bool, ImageQueryRefusal> {
            Ok(false)
        }
        fn query(&mut self) -> Result<(ImageIdentity, bool), ImageQueryRefusal> {
            Ok((self.image, false))
        }
        fn epochs(&mut self) -> Result<CompleteEpochs, ImageQueryRefusal> {
            Ok(self.epochs)
        }
        fn ranges(&mut self) -> Result<Vec<MapRange>, ImageQueryRefusal> {
            Ok(self.ranges.clone())
        }
        fn fence(&self, original: u64) -> bool {
            original == self.fence
        }
    }
    scan_with(
        &mut Reads {
            image,
            epochs,
            ranges,
            fence,
        },
        domain,
        file_slot,
        fence,
    )
}

/// Script only the I/O beneath the owning absence protocol: the full
/// maps enumeration, the attach cell and the per-candidate
/// confirmation. Absence tests still obtain their witness through all
/// of `prove_absence_with`'s checks; they cannot construct a proof or
/// replace its fence after acquisition. (Many arguments is the honest
/// shape: every sealed input is injected, none supplied.)
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn acquire_test_absence(
    domain: NativeDomainId,
    image: ImageIdentity,
    file_slot: u32,
    epochs: CompleteEpochs,
    entries: Vec<scopekit_procfs::maps::MapEntry>,
    attach_generation: u64,
    keys: Vec<scopekit_procfs::maps::ObjectKey>,
    identity: crate::discovery::instances::MappedFileIdentity,
    mut confirm: impl FnMut(
        u64,
        u64,
    ) -> Result<
        crate::discovery::instances::MappedFileIdentity,
        ImageQueryRefusal,
    >,
    fence: u64,
) -> Result<ImageAbsenceProof, ImageQueryRefusal> {
    struct Reads<F> {
        image: ImageIdentity,
        epochs: CompleteEpochs,
        entries: Vec<scopekit_procfs::maps::MapEntry>,
        attach_generation: u64,
        keys: Vec<scopekit_procfs::maps::ObjectKey>,
        identity: crate::discovery::instances::MappedFileIdentity,
        confirm: F,
        fence: u64,
    }
    impl<
        F: FnMut(
            u64,
            u64,
        )
            -> Result<crate::discovery::instances::MappedFileIdentity, ImageQueryRefusal>,
    > ScanSource for Reads<F>
    {
        fn budget(&self) -> Result<(), ImageQueryRefusal> {
            Ok(())
        }
        fn audit(&mut self) -> Result<bool, ImageQueryRefusal> {
            Ok(false)
        }
        fn query(&mut self) -> Result<(ImageIdentity, bool), ImageQueryRefusal> {
            Ok((self.image, false))
        }
        fn epochs(&mut self) -> Result<CompleteEpochs, ImageQueryRefusal> {
            Ok(self.epochs)
        }
        fn ranges(&mut self) -> Result<Vec<MapRange>, ImageQueryRefusal> {
            Ok(Vec::new())
        }
        fn fence(&self, original: u64) -> bool {
            original == self.fence
        }
    }
    impl<
        F: FnMut(
            u64,
            u64,
        )
            -> Result<crate::discovery::instances::MappedFileIdentity, ImageQueryRefusal>,
    > AbsenceScanSource for Reads<F>
    {
        fn watched_keys(&self) -> Vec<scopekit_procfs::maps::ObjectKey> {
            self.keys.clone()
        }
        fn watched_identities(&self) -> Vec<crate::discovery::instances::MappedFileIdentity> {
            vec![self.identity]
        }
        fn entries(&mut self) -> Result<Vec<scopekit_procfs::maps::MapEntry>, ImageQueryRefusal> {
            Ok(self.entries.clone())
        }
        fn attach_generation(&mut self) -> Result<u64, ImageQueryRefusal> {
            Ok(self.attach_generation)
        }
        fn confirm(
            &mut self,
            start: u64,
            end: u64,
        ) -> Result<crate::discovery::instances::MappedFileIdentity, ImageQueryRefusal> {
            (self.confirm)(start, end)
        }
    }
    prove_absence_with(
        &mut Reads {
            image,
            epochs,
            entries,
            attach_generation,
            keys,
            identity,
            confirm: &mut confirm,
            fence,
        },
        domain,
        file_slot,
        fence,
    )
}

pub(super) fn parse_batch(
    domain: NativeDomainId,
    generation: u64,
    requested: &[u64],
    bytes: &[u8],
) -> Result<ImageQueryBatch, ImageQueryRefusal> {
    if generation == 0
        || requested.is_empty()
        || requested.len() > QUERY_LIMIT
        || requested.iter().any(|cookie| {
            *cookie == 0 || *cookie > p11scope_ebpf_common::IMAGE_IDENTITY_TICKET_LIMIT
        })
        || requested
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != requested.len()
        || bytes.len() != (requested.len() + 1) * ROW_LEN
    {
        return Err(ImageQueryRefusal::Stream);
    }
    let mut images = BTreeMap::new();
    for (position, row) in bytes.as_chunks::<ROW_LEN>().0.iter().enumerate() {
        let word = |offset: usize| u64::from_le_bytes(row[offset..offset + 8].try_into().unwrap());
        let slot = u32::from_le_bytes(row[32..36].try_into().unwrap()) as usize;
        let status = u32::from_le_bytes(row[36..40].try_into().unwrap());
        if word(0) != generation {
            return Err(ImageQueryRefusal::Stream);
        }
        if position == requested.len() {
            if status != 3
                || word(8) != 0
                || word(16) != requested.len() as u64
                || slot != requested.len()
                || word(24) < requested.len() as u64 + 1
                || word(24) > VISIT_LIMIT
            {
                return Err(ImageQueryRefusal::Stream);
            }
        } else {
            if status != 1 {
                return Err(ImageQueryRefusal::Unknown);
            }
            if requested.get(slot) != Some(&word(8))
                || word(24) == 0
                || word(24) & 1 != 0
                || images
                    .insert(
                        word(8),
                        ImageIdentity {
                            task_cookie: word(8),
                            exec_id: word(16),
                        },
                    )
                    .is_some()
            {
                return Err(ImageQueryRefusal::Stream);
            }
        }
    }
    Ok(ImageQueryBatch { domain, images })
}

pub(super) fn selector_pidfd(raw: i32) -> Result<u32, ImageQueryRefusal> {
    if raw <= 0 {
        return Err(ImageQueryRefusal::Custody);
    }
    u32::try_from(raw).map_err(|_| ImageQueryRefusal::Custody)
}
