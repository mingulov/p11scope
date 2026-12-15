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
