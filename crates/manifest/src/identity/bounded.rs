//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: crates/manifest/src/identity.rs

use super::*;

/// An inspection that retains at most [`MAX_BOUNDED_PROOF_BYTES`]:
/// the inspected proof plus whether its exports answer is
/// authoritative. Files past the retention are proven from their
/// leading prefix with an unavailable identity (a prefix digest is
/// not the file's identity); under `exports_authoritative == true`
/// a miss is certain and every found export resolves through the
/// loader's hash table, while under `false` both are unproven, never
/// a negative or a positive. The authoritative flag folds the
/// exports witness fault in: a faulted walk is partial even over
/// whole bytes.
#[cfg(feature = "identify")]
#[derive(Debug)]
pub struct BoundedInspection {
    pub inspected: InspectedObject,
    pub exports_authoritative: bool,
    /// The section/dynamic extent proof held: same starts, loader
    /// ranges inside the section spans, the loader-chosen hash
    /// count equal to the section's.
    pub agree: bool,
    /// Every found export resolved through the loader's hash table:
    /// vacuous when nothing was found, and false when names were
    /// found but the extent proof failed (resolution is skipped
    /// past a failed agreement) — the same definition on the
    /// contiguous and scattered arms.
    pub resolved: bool,
    /// A wanted name matched a symbol outside the export whitelist.
    pub uncovered: bool,
    /// The open's [`ProofMeter`] ran out mid-proof (on this arm or a
    /// fallback that shared it): the gap names the exhaustion instead
    /// of a borrowed disagreement. The spend itself rides the meter,
    /// which the open's owner charges on every outcome.
    pub hash_exhausted: bool,
    pub file_len: u64,
    /// The read reached past the retention although the pre-read
    /// length was within it: the file grew during the read, so the
    /// retained prefix is a partial proof of a moving file.
    pub grew: bool,
    /// The exports answer came from scattered ranged reads past the
    /// retention instead of the leading prefix (see
    /// [`inspect_scattered_with_reader`]): identity and function
    /// starts stay unproven on that path, by name.
    pub scattered: bool,
    /// Why the scattered fallback stayed unproven, on a prefix
    /// result whose own proof is partial: the prefix gap plus this
    /// name the whole outcome. `None` on scattered results (their
    /// gap is the whole reason) and when the fallback ran clean or
    /// never ran.
    pub scattered_attempt: Option<ProofRefusal>,
}

#[cfg(feature = "identify")]
impl BoundedInspection {
    /// The named reason a partial proof is unproven, or `None` when
    /// the exports answer is authoritative.
    pub fn partial_reason(&self) -> Option<String> {
        self.refusal().map(|refusal| refusal.detail)
    }

    /// The capture-visible name of an unproven proof: the drain files
    /// one gap row per name plus the aggregate count.
    pub fn gap_reason(&self) -> Option<ProofGapReason> {
        self.refusal().map(|refusal| refusal.gap)
    }

    /// An unproven proof as one record: its gap and its full reason,
    /// chosen together so that the reason starts with what the gap
    /// is named for.
    pub fn refusal(&self) -> Option<ProofRefusal> {
        if self.exports_authoritative {
            return None;
        }
        if self.scattered {
            return Some(self.scattered_refusal());
        }
        let own = self.prefix_refusal();
        Some(match &self.scattered_attempt {
            None => own,
            // A refused attempt (torn reads, corrupt tables, I/O
            // errors) names no cause, so the prefix story stands.
            Some(attempt) if matches!(attempt.gap, ProofGapReason::Refused(_)) => ProofRefusal {
                detail: format!("{}; scattered proof unproven: {attempt}", own.detail),
                ..own
            },
            // An attempt that examined the file names the cause
            // better than the standing prefix gap.
            Some(attempt) => ProofRefusal {
                gap: attempt.gap,
                detail: format!("{attempt}; {}", own.detail),
            },
        })
    }

    /// Why the held prefix (or the whole bytes) left the exports
    /// unproven.
    fn prefix_refusal(&self) -> ProofRefusal {
        let file_len = self.file_len;
        let retained = file_len.min(MAX_BOUNDED_PROOF_BYTES);
        // A found export or an uncovered match proves a table is
        // present, so a bare miss without either keeps the historical
        // no-table text; a disagreement with either names the split
        // views.
        let table_seen = !self.inspected.exports.is_empty() || self.uncovered;
        let (gap, detail) = if self.inspected.witness_fault {
            (
                ProofGapReason::WitnessFault,
                format!(
                    "exports witness is incomplete for {file_len} bytes (fault past {retained} retained)"
                ),
            )
        } else if self.grew {
            (
                ProofGapReason::PastRetention,
                format!(
                    "prefix proof only: file grew past the {MAX_BOUNDED_PROOF_BYTES}-byte retention during the read; exports past it are unproven"
                ),
            )
        } else if retained < file_len {
            (
                ProofGapReason::PastRetention,
                format!(
                    "prefix proof only: {retained} of {file_len} bytes retained; exports past the retention are unproven"
                ),
            )
        } else if self.hash_exhausted {
            (
                ProofGapReason::HashBudgetExhausted,
                "whole bytes retained but the hash-work budget was exhausted; exports are unproven"
                    .to_string(),
            )
        } else {
            // Whole bytes, no fault, no growth, unproven: name the
            // first failing conjunct in proof order. The final else
            // is unreachable (authority false with every conjunct
            // true cannot happen) and keeps the historical text as
            // the fallthrough.
            let (cause, detail) = if !self.agree && table_seen {
                (
                    RefusalCause::ViewsDisagree,
                    "whole bytes retained but the section and dynamic-segment views disagree; exports are unproven",
                )
            } else if self.agree && self.uncovered {
                (
                    RefusalCause::UncoveredName,
                    "whole bytes retained but a wanted name matches a symbol outside the export whitelist; the miss is unproven",
                )
            } else if self.agree && !self.resolved {
                (
                    RefusalCause::Unresolvable,
                    "whole bytes retained but a found export is not loader-resolvable through the loader's hash table; exports are unproven",
                )
            } else {
                (
                    RefusalCause::NoSymbolTable,
                    "whole bytes retained but no dynamic symbol table found in them; segment-side exports are unproven",
                )
            };
            (ProofGapReason::Refused(cause), detail.to_string())
        };
        ProofRefusal { gap, detail }
    }

    /// The gap of an unproven scattered result: a faulted witness
    /// (a span truncated at its cap, or an unreadable name), else
    /// the first failing proof conjunct in order — disagreement,
    /// an uncovered wanted match, an unresolving found export. The
    /// final else keeps the historical disagreement text: the
    /// ranged authority folds truncation and shape conjuncts beyond
    /// these bits, so an unforeseen shape keeps today's wording.
    fn scattered_refusal(&self) -> ProofRefusal {
        let file_len = self.file_len;
        let (gap, detail) = if self.inspected.witness_fault {
            (
                ProofGapReason::WitnessFault,
                format!(
                    "scattered proof only: the exports witness is incomplete for {file_len} bytes; exports past the fetched ranges are unproven"
                ),
            )
        } else if self.hash_exhausted {
            (
                ProofGapReason::HashBudgetExhausted,
                format!(
                    "scattered proof only: the hash-work budget was exhausted for {file_len} bytes; exports are unproven"
                ),
            )
        } else {
            let detail = if self.agree && self.uncovered {
                format!(
                    "scattered proof only: a wanted name matches a symbol outside the export whitelist for {file_len} bytes; the miss is unproven"
                )
            } else if self.agree && !self.resolved {
                format!(
                    "scattered proof only: a found export is not loader-resolvable through the loader's hash table for {file_len} bytes; exports are unproven"
                )
            } else {
                format!(
                    "scattered proof only: the section and dynamic-segment views disagree for {file_len} bytes; exports are unproven"
                )
            };
            (ProofGapReason::ScatteredDoubt, detail)
        };
        ProofRefusal { gap, detail }
    }
}

/// [`inspect_file_with_reader_exporting`] that retains at most
/// [`MAX_BOUNDED_PROOF_BYTES`], for callers that check untrusted
/// files without their own byte budget (the file-learning drain,
/// doctor). No length comes from stat: one capped read takes
/// `cap + 1`, so complete files prove whole and files past the
/// retention — statically huge or grown mid-read — prove from the
/// held prefix with an unavailable identity (a prefix digest is not
/// the file's identity). A grown file names its growth in the gap.
/// The single stat below feeds messages and segment validation only,
/// never an allocation or loop bound. The bounds probe runs before
/// any large retention on both arms, so over-cap tables and non-ELF
/// files refuse with their named reasons first. Read errors keep
/// their precedence over parse errors, exactly as on the whole-file
/// path. Never a mapping, for the same reason as the whole-file path.
/// An unproven over-cap prefix — tables past the retention, like a
/// section table at end-of-file — falls back to
/// [`inspect_scattered_with_reader`], which proves from ranged reads
/// instead of refusing; a complete read never dispatches (every byte
/// is already held, so a second pass could only repeat the verdict).
#[cfg(feature = "identify")]
pub fn inspect_file_with_reader_bounded(
    file: &std::fs::File,
    reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    wanted: &[&str],
    meter: &mut ProofMeter,
) -> Result<BoundedInspection, ProofRefusal> {
    use RefusalCause as Cause;
    let refuse = |cause| move |detail: String| ProofRefusal::refused(cause, detail);
    // Message/validation length only: the capped read below enforces
    // the retention at the read call however the file moves, so this
    // stat can neither raise the retention nor skip the proof.
    let metadata = file
        .metadata()
        .map_err(|error| ProofRefusal::refused(Cause::Stat, format!("metadata failed: {error}")))?;
    if !metadata.file_type().is_file() {
        return Err(ProofRefusal::refused(Cause::Stat, "not a regular file"));
    }
    let file_len = metadata.len();
    // The bounds probe runs first through the same reader, so
    // over-cap tables and non-ELF files refuse with their named
    // reasons before any large retention. It shares the parse gate,
    // so its refusals agree with the parse path exactly.
    let mut reader = reader;
    let (bounds, _) = read_table_bounds_with(|bytes, offset| reader(file, bytes, offset), file_len);
    bounds.map_err(refuse(Cause::Tables))?;
    let (data, digest, grew) =
        match read_object_bytes_capped_with_digest(file, &mut reader, MAX_BOUNDED_PROOF_BYTES)
            .map_err(|error| ProofRefusal::refused(Cause::Read, error.to_string()))?
        {
            CappedRead::Complete { data, digest } => (data, digest, false),
            CappedRead::OverCap { prefix } => (prefix, None, file_len <= MAX_BOUNDED_PROOF_BYTES),
        };
    let complete = digest.is_some();
    // Segments validate against the held bytes' length when complete
    // (exact) and against the message length past the retention
    // (best-effort under a racing file; either way the parser stays
    // inside the retained bytes, so staleness only refuses or doubts,
    // never proves beyond them).
    let validation_len = if complete {
        data.len() as u64
    } else {
        file_len
    };
    let prefix = classified_object(&data).and_then(|(object, abi)| {
        let executable_ranges = validated_segment_ranges(&object, validation_len)?;
        Ok((object, abi, executable_ranges))
    });
    match prefix {
        Ok((object, abi, executable_ranges)) => {
            let walk = if wanted.is_empty() {
                ExportWalk::default()
            } else {
                exports_matching_in_object(&object, wanted, &INTERFACE_GETTER_NAMES)
            };
            if walk.duplicate_flood {
                return Err(ProofRefusal::refused(
                    Cause::DuplicateExports,
                    DUPLICATE_FLOOD_REFUSAL,
                ));
            }
            let found: Vec<&str> = walk.exports.iter().map(|(name, _)| name.as_str()).collect();
            // Authority is extent plus resolution plus coverage: the
            // section must cover the runtime extent (a miss is
            // certain), every found name must resolve through the
            // loader's hash table (a positive is loader-resolvable,
            // never a blind-table false positive), and no wanted
            // name may sit present-but-uncovered (its miss doubts).
            // Both halves spend from the open's one meter; the named
            // conjuncts below feed the gap reason.
            let agree = exports_proof_within_prefix(&data, meter);
            let uncovered = walk.uncovered;
            // One `resolved` definition on both arms: vacuous when
            // nothing was found, else the extent proof must hold
            // and every found name must resolve — resolution is
            // skipped outright past a failed agreement, exactly
            // like the scattered arm.
            let resolved = found.is_empty()
                || (agree && found_exports_resolve_within_prefix(&data, &found, meter));
            let exports_authoritative = agree && !walk.witness_fault && !uncovered && resolved;
            let retained = data.len() as u64;
            let identity = if complete {
                let sha256 = hex(&digest.expect("a complete read streams its digest"));
                identify_parsed_object(&object, &sha256)
            } else {
                let note = if grew {
                    format!(
                        "prefix proof only: file grew past the {MAX_BOUNDED_PROOF_BYTES}-byte retention during the read; identity unproven"
                    )
                } else {
                    format!(
                        "prefix proof only: {retained} of {file_len} bytes retained; identity unproven"
                    )
                };
                ObjectIdentity {
                    kind: IdentityKind::Unavailable,
                    value: None,
                    sha256: None,
                    reusable: false,
                    note: Some(note),
                }
            };
            let prefix = BoundedInspection {
                inspected: InspectedObject {
                    identity,
                    executable_ranges,
                    abi,
                    exports: walk.exports,
                    definition_exports: walk.definition_exports,
                    getter_present: walk.marker_present,
                    witness_fault: walk.witness_fault,
                    function_starts: function_starts_in_object(&object)
                        .map_err(refuse(Cause::FunctionStarts))?,
                },
                exports_authoritative,
                agree,
                resolved,
                uncovered,
                hash_exhausted: meter.exhausted(),
                file_len,
                grew,
                scattered: false,
                scattered_attempt: None,
            };
            // A complete read holds every byte, so a second pass over
            // the same bytes could only repeat the verdict (the ranged
            // walks mirror the contiguous ones); an authoritative
            // prefix already proves. Only an unproven over-cap prefix
            // — tables past the retention — earns the scattered pass.
            if complete || prefix.exports_authoritative {
                return Ok(prefix);
            }
            // The scattered fallback spends from the same meter: one
            // allowance per open, never two.
            Ok(finish_with_scattered(
                file, reader, wanted, file_len, prefix, meter,
            ))
        }
        Err(prefix_reason) => {
            // A complete read that will not parse is corrupt, not
            // scattered: every byte is held and the parser refused
            // them. Past the retention the parser may simply be
            // missing tables, so the scattered pass gets its chance:
            // when it examines the file its verdict and gap replace
            // the prefix refusal (the scattered verdict carries its
            // own exports; a refusal must not drop them); only when
            // both refuse do both reasons join the refusal.
            if complete {
                return Err(ProofRefusal::refused(Cause::Parse, prefix_reason));
            }
            match inspect_scattered_with_reader(file, reader, wanted, file_len, meter) {
                Ok(scattered) => Ok(scattered),
                Err(reason) => Err(ProofRefusal::refused(
                    Cause::Parse,
                    format!("{prefix_reason}; scattered proof unproven: {reason}"),
                )),
            }
        }
    }
}

/// The scattered counterpart of [`inspect_file_with_reader_bounded`]:
/// the same exports verdicts from positioned reads at the tables'
/// offsets instead of a leading prefix. Proves past any file offset:
/// every fetched range is length-capped (program table 64 KiB,
/// section table 1 MiB, dynamic segment 1 MiB, each symbol/string
/// span 64 MiB), so an offset never sizes retention, and a
/// size/timestamp pin brackets the fetch and every hash read the
/// proof uses — a file that moves under it refuses as torn by name
/// instead of mixing generations. The
/// exports-authority rule mirrors the prefix proof exactly: the
/// section must cover the hash-established runtime extent (a miss
/// is certain), and every found export must resolve through the
/// loader's hash table (a positive is loader-resolvable) — a blind
/// hash over live section bytes doubts, never an authoritative
/// positive. Identity stays unavailable — ranges prove exports, not
/// the file's bytes — and function starts report empty (unproven
/// past the retention, named in the identity note). `file_len` is
/// the dispatching message length. Read errors refuse; hash reads
/// doubt on any failure, inside the same pin bracket.
#[cfg(feature = "identify")]
pub fn inspect_scattered_with_reader(
    file: &std::fs::File,
    reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    wanted: &[&str],
    file_len: u64,
    meter: &mut ProofMeter,
) -> Result<BoundedInspection, String> {
    let scopekit_elf::RangedProof {
        ranged,
        walk,
        agree,
        resolved,
    } = scopekit_elf::fetch_ranged_elf_with_proof(
        file,
        reader,
        wanted,
        &INTERFACE_GETTER_NAMES,
        meter,
    )?;
    if walk.duplicate_flood {
        return Err(DUPLICATE_FLOOD_REFUSAL.to_string());
    }
    // Authority is extent plus resolution plus coverage, exactly
    // like the prefix proof: the section must cover the runtime
    // extent, every found name must resolve through the loader's
    // hash table, and no wanted name may sit present-but-uncovered.
    let uncovered = walk.uncovered;
    let exports_authoritative =
        ranged_exports_authoritative(&ranged, agree, walk.witness_fault, uncovered) && resolved;
    let note = format!(
        "scattered proof: exports proven from ranged reads past the {MAX_BOUNDED_PROOF_BYTES}-byte retention; identity and function starts unproven"
    );
    Ok(BoundedInspection {
        inspected: InspectedObject {
            identity: ObjectIdentity {
                kind: IdentityKind::Unavailable,
                value: None,
                sha256: None,
                reusable: false,
                note: Some(note),
            },
            executable_ranges: ranged.executable_ranges,
            abi: ranged.abi,
            exports: walk.exports,
            definition_exports: walk.definition_exports,
            getter_present: walk.marker_present,
            witness_fault: walk.witness_fault,
            function_starts: Vec::new(),
        },
        exports_authoritative,
        agree,
        resolved,
        uncovered,
        hash_exhausted: meter.exhausted(),
        file_len,
        grew: false,
        scattered: true,
        scattered_attempt: None,
    })
}

/// Runs the scattered fallback for an unproven over-cap prefix: an
/// authoritative scattered proof replaces the prefix, otherwise the
/// prefix stands with the attempt named. The attempt spends from the
/// open's one meter, so a standing prefix still carries the whole
/// open's spend (and its exhaustion), never a discarded attempt's.
#[cfg(feature = "identify")]
pub(super) fn finish_with_scattered(
    file: &std::fs::File,
    reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    wanted: &[&str],
    file_len: u64,
    prefix: BoundedInspection,
    meter: &mut ProofMeter,
) -> BoundedInspection {
    match inspect_scattered_with_reader(file, reader, wanted, file_len, meter) {
        Ok(scattered) if scattered.exports_authoritative => scattered,
        Ok(scattered) => BoundedInspection {
            scattered_attempt: scattered.refusal(),
            hash_exhausted: meter.exhausted(),
            ..prefix
        },
        Err(reason) => BoundedInspection {
            scattered_attempt: Some(ProofRefusal::refused(RefusalCause::Scattered, reason)),
            hash_exhausted: meter.exhausted(),
            ..prefix
        },
    }
}
