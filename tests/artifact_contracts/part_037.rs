
/// Task 7 read gate (spec §17.1 layer 3): the shared return adapter
/// — the exact body the BPF return calls — reads through a
/// faulting memory model, so a widened read faults instead of
/// merely missing the pin. Every (kind, layout) case emits over
/// its exact span; a window shrunk by one byte where reads reach
/// the span edge, a hole punched in any pinned range, and a NULL
/// pointer each resolve unavailable. Expected spans and ranges are
/// transcribed from the spec, not from the implementation consts.
#[test]
#[allow(clippy::type_complexity)]
fn task7_info_reads_fault_outside_their_spans() {
    use p11scope_ebpf_common::LinuxLayout::{Ilp32, Lp64};
    use p11scope_ebpf_common::inventory_info::{
        INFO_KIND_MECHANISM, INFO_KIND_PROVIDER, INFO_KIND_TOKEN, INFO_LAYOUT_ILP32,
        INFO_LAYOUT_LP64, INFO_PAYLOAD_MAX,
    };
    use p11scope_ebpf_common::object_flow::{InfoReturnVerdict, InfoStart, adapter_info_return};
    use p11scope_ebpf_common::{FnByteReader, LinuxLayout};
    // (kind, layout, layout code, span, ranges in struct order,
    // reads_reach_span_end)
    let cases: [(u8, LinuxLayout, u8, u64, &[(u16, u16)], bool); 6] = [
        (
            INFO_KIND_PROVIDER,
            Lp64,
            INFO_LAYOUT_LP64,
            88,
            &[(0, 34), (40, 42)],
            false,
        ),
        (
            INFO_KIND_PROVIDER,
            Ilp32,
            INFO_LAYOUT_ILP32,
            76,
            &[(0, 34), (36, 38)],
            false,
        ),
        (
            INFO_KIND_TOKEN,
            Lp64,
            INFO_LAYOUT_LP64,
            208,
            &[(32, 48), (96, 8), (136, 16), (184, 4)],
            false,
        ),
        (
            INFO_KIND_TOKEN,
            Ilp32,
            INFO_LAYOUT_ILP32,
            160,
            &[(32, 48), (96, 4), (116, 8), (140, 4)],
            false,
        ),
        (
            INFO_KIND_MECHANISM,
            Lp64,
            INFO_LAYOUT_LP64,
            24,
            &[(0, 24)],
            true,
        ),
        (
            INFO_KIND_MECHANISM,
            Ilp32,
            INFO_LAYOUT_ILP32,
            12,
            &[(0, 12)],
            true,
        ),
    ];
    for (kind, layout, layout_code, span, ranges, reaches_end) in cases {
        let label = format!("kind {kind} layout {layout_code}");
        let base = 0x5000u64;
        let stash = InfoStart {
            info_ptr: base,
            slot: 3,
            mechanism: 5,
            kind,
            layout: layout_code,
            reserved: [0; 6],
        };
        // Over the exact span: emits, and every read lands inside.
        let mut observed = Vec::new();
        let mut payload = [0u8; INFO_PAYLOAD_MAX];
        let verdict = {
            let observed = &mut observed;
            let mut reader = FnByteReader(|address: u64, _layout: LinuxLayout, out: &mut [u8]| {
                let offset = address.checked_sub(base).unwrap();
                assert!(
                    offset + out.len() as u64 <= span,
                    "{label}: read [{offset}, {}) escapes the {span}-byte span",
                    offset + out.len() as u64,
                );
                observed.push((offset, out.len()));
                out.fill(0xAA);
                Ok(())
            });
            adapter_info_return(&stash, 0, layout, &mut payload, &mut reader)
        };
        assert!(
            matches!(verdict, InfoReturnVerdict::Emit(_)),
            "{label}: emits over its span"
        );
        let expected: Vec<(u64, usize)> = ranges
            .iter()
            .map(|(off, len)| (u64::from(*off), usize::from(*len)))
            .collect();
        assert_eq!(observed, expected, "{label}: reads match the pin");
        // A window shrunk by one byte faults where reads reach the
        // span edge: the gate catches the edge read.
        if reaches_end {
            let mut payload = [0u8; INFO_PAYLOAD_MAX];
            let mut reader = FnByteReader(|address: u64, _layout: LinuxLayout, out: &mut [u8]| {
                let offset = address.checked_sub(base).ok_or(())?;
                if offset + out.len() as u64 > span - 1 {
                    return Err(());
                }
                out.fill(0xAA);
                Ok(())
            });
            assert_eq!(
                adapter_info_return(&stash, 0, layout, &mut payload, &mut reader),
                InfoReturnVerdict::Unavailable,
                "{label}: one byte past the shrunk window faults"
            );
        }
        // A hole in any pinned range resolves unavailable: every
        // pinned byte is really read.
        for (hole_off, hole_len) in ranges {
            let hole_off = u64::from(*hole_off);
            let hole_end = hole_off + u64::from(*hole_len);
            let mut payload = [0u8; INFO_PAYLOAD_MAX];
            let mut reader = FnByteReader(|address: u64, _layout: LinuxLayout, out: &mut [u8]| {
                let offset = address.checked_sub(base).ok_or(())?;
                if offset < hole_end && hole_off < offset + out.len() as u64 {
                    return Err(());
                }
                out.fill(0xAA);
                Ok(())
            });
            assert_eq!(
                adapter_info_return(&stash, 0, layout, &mut payload, &mut reader),
                InfoReturnVerdict::Unavailable,
                "{label}: a hole in range {hole_off}+{hole_len} faults"
            );
        }
        // A NULL pointer joins to nothing through the same gate.
        let null = InfoStart {
            info_ptr: 0,
            ..stash
        };
        let mut payload = [0u8; INFO_PAYLOAD_MAX];
        let mut reader = FnByteReader(|address: u64, _layout: LinuxLayout, out: &mut [u8]| {
            let offset = address.checked_sub(base).ok_or(())?;
            if offset + out.len() as u64 > span {
                return Err(());
            }
            out.fill(0xAA);
            Ok(())
        });
        assert_eq!(
            adapter_info_return(&null, 0, layout, &mut payload, &mut reader),
            InfoReturnVerdict::Unavailable,
            "{label}: NULL reads nothing"
        );
    }
}
