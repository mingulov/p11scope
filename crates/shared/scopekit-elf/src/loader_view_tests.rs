//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The one loader view: containment in the same segment, the
//! file-backed edge, and the plain-layout rule.
use super::*;

fn load(vaddr: u64, offset: u64, filesz: u64, memsz: u64, executable: bool) -> LoadSegment {
    LoadSegment {
        vaddr,
        offset,
        filesz,
        memsz,
        executable,
    }
}

fn two_loads() -> LoaderView {
    LoaderView::new(vec![
        load(0x1000, 0x0, 0x800, 0x800, true),
        load(0x3000, 0x2000, 0x100, 0x400, false),
    ])
}

#[test]
fn extents_translate_through_the_one_containing_segment() {
    let view = two_loads();
    assert_eq!(view.file_offset(0x1010, 0x10), Some(0x10));
    assert_eq!(view.file_offset(0x3080, 0x80), Some(0x2080));
    // The whole extent, not just its start: crossing the file-backed
    // edge (into zero fill) or the segment's end doubts.
    assert_eq!(view.file_offset(0x3080, 0x81), None);
    assert_eq!(view.file_offset(0x17f0, 0x20), None);
    // Unmapped and zero-fill addresses name no file byte.
    assert_eq!(view.file_offset(0x2000, 1), None);
    assert_eq!(view.file_offset(0x3100, 1), None);
    // An empty extent still needs its byte.
    assert_eq!(view.file_offset(0x1800, 0), None);
    assert_eq!(view.file_offset(0x17ff, 0), Some(0x7ff));
}

#[test]
fn a_memory_size_short_of_the_file_size_bounds_the_file_bytes() {
    let view = LoaderView::new(vec![load(0x1000, 0, 0x800, 0x400, false)]);
    assert_eq!(view.file_offset(0x13ff, 1), Some(0x3ff));
    assert_eq!(view.file_offset(0x1400, 1), None);
}

#[test]
fn executable_offsets_resolve_only_through_pf_x_loads() {
    let view = two_loads();
    assert_eq!(view.executable_file_offset(0x1004), Some(0x4));
    assert_eq!(view.executable_file_offset(0x3004), None);
    assert_eq!(view.file_offset(0x3004, 1), Some(0x2004));
}

#[test]
fn the_dynamic_segment_must_land_whole_on_its_file_range() {
    let view = two_loads();
    assert!(view.dynamic_segment_agrees(0x3000, 0x2000, 0x100));
    assert!(!view.dynamic_segment_agrees(0x3000, 0x2008, 0x100));
    assert!(!view.dynamic_segment_agrees(0x3000, 0x2000, 0x101));
}

#[test]
fn any_overlap_or_wrap_doubts_every_translation() {
    let healthy = two_loads();
    assert!(healthy.is_plain());
    assert_eq!(healthy.file_offset(0x1010, 0x10), Some(0x10));
    for loads in [
        // A later file-backed load over the middle of the first.
        vec![
            load(0x1000, 0x0, 0x800, 0x800, true),
            load(0x1400, 0x4400, 0x100, 0x100, false),
        ],
        // A later load's zero fill over the first's file bytes.
        vec![
            load(0x1000, 0x0, 0x800, 0x800, true),
            load(0x1400, 0x4400, 0, 0x100, false),
        ],
        // An earlier load's zero fill under a later load.
        vec![
            load(0x1000, 0x0, 0x100, 0x2000, true),
            load(0x1800, 0x4800, 0x100, 0x100, false),
        ],
        // A load whose memory range wraps.
        vec![
            load(0x1000, 0x0, 0x800, 0x800, true),
            load(u64::MAX - 0x10, 0x4fef, 0x8, 0x100, false),
        ],
        // A load whose file range wraps (DS F5).
        vec![
            load(0x1000, 0x0, 0x800, 0x800, true),
            load(0x4fef, u64::MAX - 0x10, 0x100, 0x100, false),
        ],
    ] {
        let view = LoaderView::new(loads.clone());
        assert!(!view.is_plain(), "{loads:?}");
        assert_eq!(view.file_offset(0x1010, 0x10), None, "{loads:?}");
        assert_eq!(view.executable_file_offset(0x1010), None, "{loads:?}");
        assert!(!view.dynamic_segment_agrees(0x1000, 0, 0x10), "{loads:?}");
    }
    // Touching (end == next start) is not an overlap.
    let touching = LoaderView::new(vec![
        load(0x1000, 0x0, 0x800, 0x1000, true),
        load(0x2000, 0x1000, 0x100, 0x100, false),
    ]);
    assert_eq!(touching.file_offset(0x2000, 0x100), Some(0x1000));
}

/// A dynamic string table split across two loads that continue each
/// other exactly (the next load starts where the holding load's
/// file-backed memory ends, at the next file offset): the loader
/// reads one span, so the view translates it to the one file range.
/// Real post-link layouts split `DT_STRTAB` this way (a redistributed
/// interpreter whose first load ends mid-strings); doubting the span
/// files a settled refused gap on an ordinary file. Each twin keeps
/// a plain layout and still doubts: a memory gap, a skewed file
/// offset, and a zero-mapped load parked at the seam.
#[test]
fn contiguous_loads_bridge_one_file_range() {
    let split = LoaderView::new(vec![
        load(0x1000, 0x0, 0x1000, 0x1000, false),
        load(0x2000, 0x1000, 0x1000, 0x1000, false),
    ]);
    assert!(split.is_plain());
    // Inside one load, as before.
    assert_eq!(split.file_offset(0x1500, 0x800), Some(0x500));
    // Ending exactly at the edge needs no bridge.
    assert_eq!(split.file_offset(0x1c00, 0x400), Some(0xc00));
    // Spanning the seam reads one file range.
    assert_eq!(split.file_offset(0x1c00, 0x800), Some(0xc00));
    // Past the second load's edge still doubts.
    assert_eq!(split.file_offset(0x1c00, 0x1401), None);
    // A memory gap between the loads: the span would read unmapped bytes.
    let gap = LoaderView::new(vec![
        load(0x1000, 0x0, 0x1000, 0x1000, false),
        load(0x3000, 0x1000, 0x1000, 0x1000, false),
    ]);
    assert!(gap.is_plain());
    assert_eq!(gap.file_offset(0x1c00, 0x800), None);
    // A skewed file offset: the span would read another file range.
    let skewed = LoaderView::new(vec![
        load(0x1000, 0x0, 0x1000, 0x1000, false),
        load(0x2000, 0x2000, 0x1000, 0x1000, false),
    ]);
    assert!(skewed.is_plain());
    assert_eq!(skewed.file_offset(0x1c00, 0x800), None);
    // Touching addresses with disjoint file ranges: the start holds
    // in the second load (never the first, whose edge it is), and a
    // span across still doubts.
    let abutting = LoaderView::new(vec![
        load(0x1000, 0x0, 0x1000, 0x1000, false),
        load(0x2000, 0x5000, 0x1000, 0x1000, false),
    ]);
    assert!(abutting.is_plain());
    assert_eq!(abutting.file_offset(0x2000, 0x10), Some(0x5000));
    assert_eq!(abutting.file_offset(0x1c00, 0x800), None);
    // A zero-mapped load parked at the seam maps no byte forward.
    let parked = LoaderView::new(vec![
        load(0x1000, 0x0, 0x1000, 0x1000, false),
        load(0x2000, 0x1000, 0x0, 0x0, false),
    ]);
    assert!(parked.is_plain());
    assert_eq!(parked.file_offset(0x1c00, 0x800), None);
    // A load with file bytes but no memory at the seam carries no
    // bytes, so the find passes it over and the seam doubts.
    let unmapped = LoaderView::new(vec![
        load(0x1000, 0x0, 0x1000, 0x1000, false),
        load(0x2000, 0x1000, 0x100, 0x0, false),
    ]);
    assert!(unmapped.is_plain());
    assert_eq!(unmapped.file_offset(0x1c00, 0x800), None);
    // A load with memory but no file bytes at the seam likewise
    // carries nothing: zero fill is not a file range.
    let zerofill_only = LoaderView::new(vec![
        load(0x1000, 0x0, 0x1000, 0x1000, false),
        load(0x2000, 0x1000, 0x0, 0x100, false),
    ]);
    assert!(zerofill_only.is_plain());
    assert_eq!(zerofill_only.file_offset(0x1c00, 0x800), None);
}

/// The bridge walks more than one seam: three contiguous loads carry
/// an extent across both, while an extent past the last edge doubts.
#[test]
fn contiguous_loads_bridge_across_two_seams() {
    let three = LoaderView::new(vec![
        load(0x1000, 0x0, 0x1000, 0x1000, false),
        load(0x2000, 0x1000, 0x1000, 0x1000, false),
        load(0x3000, 0x2000, 0x1000, 0x1000, false),
    ]);
    assert!(three.is_plain());
    assert_eq!(three.file_offset(0x1c00, 0x1500), Some(0xc00));
    assert_eq!(three.file_offset(0x1c00, 0x2401), None);
}

/// Table order must not change a plain bridge: the continuer is
/// unique by address, so the same extent translates identically
/// whether the holding load or its neighbour comes first.
#[test]
fn contiguous_bridge_carrier_ignores_table_order() {
    let forward = LoaderView::new(vec![
        load(0x1000, 0x0, 0x1000, 0x1000, false),
        load(0x2000, 0x1000, 0x1000, 0x1000, false),
    ]);
    let reversed = LoaderView::new(vec![
        load(0x2000, 0x1000, 0x1000, 0x1000, false),
        load(0x1000, 0x0, 0x1000, 0x1000, false),
    ]);
    assert!(forward.is_plain());
    assert!(reversed.is_plain());
    assert_eq!(forward.file_offset(0x1c00, 0x800), Some(0xc00));
    assert_eq!(reversed.file_offset(0x1c00, 0x800), Some(0xc00));
    assert_eq!(forward.file_offset(0x1c00, 0x1401), None);
    assert_eq!(reversed.file_offset(0x1c00, 0x1401), None);
}

/// A zero-length load may share the exact seam with a real continuer
/// and still leave the layout plain; it carries no bytes, so the
/// bridge skips it and the verdict is the same either table order.
/// Selecting it would stall (zero step) or depend on order.
#[test]
fn contiguous_bridge_skips_a_zero_length_duplicate_at_the_seam() {
    let zero_first = LoaderView::new(vec![
        load(0x1000, 0x0, 0x1000, 0x1000, false),
        load(0x2000, 0x1000, 0x0, 0x0, false),
        load(0x2000, 0x1000, 0x1000, 0x1000, false),
    ]);
    let real_first = LoaderView::new(vec![
        load(0x1000, 0x0, 0x1000, 0x1000, false),
        load(0x2000, 0x1000, 0x1000, 0x1000, false),
        load(0x2000, 0x1000, 0x0, 0x0, false),
    ]);
    assert!(zero_first.is_plain());
    assert!(real_first.is_plain());
    assert_eq!(zero_first.file_offset(0x1c00, 0x800), Some(0xc00));
    assert_eq!(real_first.file_offset(0x1c00, 0x800), Some(0xc00));
}

/// A continuer may carry `memsz != filesz` in either direction and
/// still be plain: only its file-backed memory (`min(filesz, memsz)`)
/// continues the extent. A memory-short tail (`filesz > memsz`) and
/// the ordinary zero-fill tail (`filesz < memsz`) each accept an
/// extent ending exactly at the backed edge and doubt one byte past
/// it. Stepping by either size alone would accept the past-edge byte.
#[test]
fn contiguous_bridge_stops_at_a_memsz_short_file_backed_edge() {
    let short = LoaderView::new(vec![
        load(0x1000, 0x0, 0x1000, 0x1000, false),
        load(0x2000, 0x1000, 0x1000, 0x800, false),
    ]);
    assert!(short.is_plain());
    assert_eq!(short.file_offset(0x1c00, 0xc00), Some(0xc00));
    assert_eq!(short.file_offset(0x1c00, 0xc01), None);
    let zerofill = LoaderView::new(vec![
        load(0x1000, 0x0, 0x1000, 0x1000, false),
        load(0x2000, 0x1000, 0x800, 0x1000, false),
    ]);
    assert!(zerofill.is_plain());
    assert_eq!(zerofill.file_offset(0x1c00, 0xc00), Some(0xc00));
    assert_eq!(zerofill.file_offset(0x1c00, 0xc01), None);
}

/// Devin fix10 F1/F2: the loader maps whole pages, so two loads that
/// share a page overlap even when their exact ranges only touch; a
/// load whose address and offset disagree modulo the page maps other
/// bytes than `p_offset` names; and a second `PT_DYNAMIC` (glibc keeps
/// the last, readers the first) doubts. Each twin translates.
#[test]
fn shared_pages_skewed_offsets_and_a_second_dynamic_doubt() {
    let touching = |second: u64| {
        LoaderView::new(vec![
            load(0x1000, 0x0, 0x800, 0x800, true),
            load(second, second - 0x1000, 0x10, 0x10, false),
        ])
    };
    assert!(
        !touching(0x1800).is_plain(),
        "same page, exact ranges touch"
    );
    assert!(!touching(0x1ff0).is_plain(), "same last page");
    assert!(touching(0x2000).is_plain(), "the next page");
    assert_eq!(touching(0x2000).file_offset(0x1010, 0x10), Some(0x10));
    let skewed = |offset: u64| LoaderView::new(vec![load(0x1000, offset, 0x800, 0x800, true)]);
    assert!(
        !skewed(0x10).is_plain(),
        "vaddr and offset disagree mod page"
    );
    assert!(skewed(0x3000).is_plain(), "congruent offsets translate");
    let wraps = LoaderView::new(vec![load(
        u64::MAX - 0x1ff,
        u64::MAX - 0x1ff,
        0x100,
        0x100,
        false,
    )]);
    assert!(!wraps.is_plain(), "the page-rounded end wraps");
    for (count, plain) in [(0, true), (1, true), (2, false), (3, false)] {
        let view = two_loads().dynamic_segments(count);
        assert_eq!(view.is_plain(), plain, "{count} PT_DYNAMIC");
        assert_eq!(view.file_offset(0x1010, 0x10).is_some(), plain, "{count}");
    }
}
