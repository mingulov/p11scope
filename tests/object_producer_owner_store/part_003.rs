
#[test]
fn object_producer_scrub_preserves_whole_side_and_neighbors() {
    owner_fixture::run_object_subcommand(
        "object_producer_scrub_preserves_whole_side_and_neighbors",
        "object custody complete scrub passed",
    );
    let directory = tempfile::tempdir().expect("complete emitted side scrub");
    let object = embedded_object(directory.path());
    let mode = if cfg!(feature = "wide-detailed-2112") {
        "scrubs-wide"
    } else {
        "scrubs"
    };
    println!("{}", run_object_checker(&object, mode));
}

/// Actual emitted-object custody checks: exact owned-map allocation,
/// bounded leaf frames with no nested calls, bounded root call chains, and
/// fault-call placement. Modes: `frames`, `return-fault`, `exec-exit-fault`.
const OBJECT_CHECKER: &str = r##"
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path('scripts').resolve()))
from _loader import load_path

checker = load_path(Path('scripts/check-bpf-map-defs.py'), 'object_custody_checker')

LEAF_FRAME_BOUND = 64
ROOT_CHAIN_BOUND = 512


def bodies_and_relocations(data):
    elf = checker.Elf(data)
    bodies = {(s[3], s[4]): s
              for s in elf.symbols if s[1] & 15 == 2 and s[5] and s[3]}
    raws = {elf.indices[name]: raw for name, (_, raw) in elf.sections.items()}
    offsets = {elf.indices[name]: row[4] for name, (row, _) in elf.sections.items()}
    relocations = {}
    for row, raw in elf.sections.values():
        if row[1] == 9 and row[7] in {key[0] for key in bodies}:
            for at in range(0, len(raw), 16):
                address, info = struct.unpack_from('<QQ', raw, at)
                relocations[row[7], address] = (info & 0xffffffff, elf.symbols[info >> 32])
    return elf, raws, offsets, bodies, relocations


def only(bodies, name):
    matches = [key for key, symbol in bodies.items() if symbol[0] == name]
    assert len(matches) == 1, f'expected one defined {name}, saw {len(matches)}'
    return matches[0]


def body_of(raws, bodies, key):
    symbol = bodies[key]
    return raws[key[0]][key[1]:key[1] + symbol[5]]


def frame_of(body):
    insns = [struct.unpack_from('<BBhi', body, at) for at in range(0, len(body), 8)]
    depth, deepest = 0, None
    for index, (op, reg, offset, immediate) in enumerate(insns):
        if ((op & 7 in (2, 3) and reg & 15 == 10)
                or (op & 7 == 1 and reg >> 4 == 10)) and offset < 0:
            if -offset > depth:
                depth, deepest = -offset, ('off', index)
        if (index and op == 0x07 and immediate < 0
                and insns[index - 1][:2] == (0xbf, 0xa0 | (reg & 15))):
            if -immediate > depth:
                depth, deepest = -immediate, ('imm', index)
    return depth, deepest, insns


def file_offset(offsets, key, index, field):
    return offsets[key[0]] + key[1] + index * 8 + field


def pseudo_calls(raws, offsets, bodies, relocations, key):
    body = body_of(raws, bodies, key)
    calls = []
    for index in range(0, len(body) // 8):
        op, reg, _, immediate = struct.unpack_from('<BBhi', body, index * 8)
        if op != 0x85 or reg >> 4 != 1:
            continue
        relocation = relocations.get((key[0], key[1] + index * 8))
        if relocation and relocation[0] == 10:
            target = relocation[1]
            resolved = (target[3], target[4] + (immediate + 1) * 8)
        elif relocation:
            raise AssertionError(f'unknown call relocation in {bodies[key][0]}')
        else:
            resolved = (key[0], key[1] + index * 8 + (immediate + 1) * 8)
        assert resolved in bodies, f'unresolved call in {bodies[key][0]}'
        calls.append((index, resolved, file_offset(offsets, key, index, 4)))
    return calls


def longest_chain(raws, bodies, relocations, offsets, root):
    frames = {}

    def frame(key):
        if key not in frames:
            frames[key] = frame_of(body_of(raws, bodies, key))[0]
        return frames[key]

    done = {}

    def visit(key, path):
        assert key not in path, f'call cycle through {bodies[key][0]}'
        if key in done:
            return done[key]
        best, best_path = 0, ()
        for _, target, _ in pseudo_calls(raws, offsets, bodies, relocations, key):
            total, sub = visit(target, path + (key,))
            if total > best:
                best, best_path = total, sub
        # Conservative 32 B floor (>= kernel): round every subprogram on
        # the path up to 32 bytes with a 32-byte floor, even a stackless
        # leaf: round_up(max(depth, 1), 32) per check_max_stack_depth. An
        # empty frame still costs a level, so the static chain counts it
        # too.
        rounded = ((max(frame(key), 1) + 31) // 32) * 32
        done[key] = (rounded + best, (bodies[key][0],) + best_path)
        return done[key]

    return visit(root, ())


def check_maps(report, diagnostic=False, wide=False, marker=False):
    allowed = checker.DIAGNOSTIC_GLOBAL_HELPERS if diagnostic else frozenset()
    maps, programs, symbols = checker.inspect(sys.argv[1], allowed)
    variant = None
    if diagnostic or wide:
        # Explicit feature mode: allow only its exact decoder helpers, then
        # require the entire frozen map/program/symbol inventory for the
        # exact capacity/metadata profile. Plain 'frames' keeps its
        # object-relative checks below with no frozen comparison. The
        # wide release object carries the marker set; marker-off wide
        # builds keep the marker-free variant.
        if wide and not diagnostic:
            variant = 'wide' if marker else 'wide-default'
        else:
            variant = ('wide-' if wide else '') + ('diagnostic' if diagnostic else 'default')
    if variant:
        checker.validate_inventory(variant, maps, programs, symbols)
    for name in ('OBJECT_START', 'OBJECT_DESCRIPTORS', 'OBJECT_ZERO'):
        assert name in maps, f'missing owned map {name}'
    start = maps['OBJECT_START']
    assert (start['type'], start['key_size'], start['value_size'], start['flags']) == (1, 16, 432, 0), start
    assert start['max_entries'] == maps['START']['max_entries'], (start, maps['START'])
    descriptors = maps['OBJECT_DESCRIPTORS']
    assert (descriptors['type'], descriptors['key_size'], descriptors['value_size'],
            descriptors['max_entries'], descriptors['flags']) == (2, 4, 16, 105, 128), descriptors
    zero = maps['OBJECT_ZERO']
    assert (zero['type'], zero['key_size'], zero['value_size'],
            zero['max_entries'], zero['flags']) == (2, 4, 432, 1, 128), zero
    for name in ('OBJECT_START', 'OBJECT_DESCRIPTORS', 'OBJECT_ZERO', 'START'):
        got = maps[name]
        report.append(f"map {name}: type={got['type']} key={got['key_size']} "
                      f"value={got['value_size']} max={got['max_entries']} flags={got['flags']}")


def check_leaves(data, report):
    elf, raws, offsets, bodies, relocations = bodies_and_relocations(data)
    text = elf.indices['.text']
    leaves = {}
    # No monolithic native drain exists: query plus retire is the drain, so
    # the retired name stays out of the object. Re-adding it nests one level
    # deeper than the call-chain budget below allows.
    for missing in ('p11_object_return_remove',):
        matches = [key for key, symbol in bodies.items() if symbol[0] == missing]
        assert not matches, f'{missing} must stay out of the BPF object'
        report.append(f'absent {missing}: query-plus-retire drain pinned')
    # The constructor keeps the existing scalar lease/refund boundaries for
    # admission complexity. Query and fault remain true leaves. All own frames
    # stay bounded, and complete constructor paths count in the root budget.
    for name in ('p11_owner_start_begin', 'p11_owner_start_aggregate', 'p11_object_side_get', 'p11_object_fault'):
        key = only(bodies, name)
        symbol = bodies[key]
        assert symbol[3] == text and symbol[5], f'{name} must be a defined .text function'
        depth, deepest, _ = frame_of(body_of(raws, bodies, key))
        assert depth <= LEAF_FRAME_BOUND, f'{name} frame {depth} exceeds {LEAF_FRAME_BOUND}'
        leaves[name] = (key, depth, deepest)
        report.append(f'helper {name}: frame={depth}')
        nested = pseudo_calls(raws, offsets, bodies, relocations, key)
        if name in ('p11_owner_start_begin', 'p11_owner_start_aggregate'):
            children = {bodies[target][0] for _, target, _ in nested}
            assert children == {'p11_owner_lease', 'p11_owner_refund'}, \
                f'{name} must retain only scalar lease/refund children: {children}'
            if name == 'p11_owner_start_aggregate':
                # Aggregate creates no identity/side custody. Ambiguous old
                # invocations may still require checked side retirement.
                maps_section = elf.indices['.maps']
                map_names = {symbol[4]: symbol[0] for symbol in elf.symbols
                             if symbol[3] == maps_section and symbol[1] & 15 == 1}
                referenced = set()
                map_loads = {}
                for (section, address), (kind, target) in relocations.items():
                    if section != key[0] or not key[1] <= address < key[1]+symbol[5] or kind != 1:
                        continue
                    immediate = struct.unpack_from('<i', raws[section], address+4)[0]
                    mapped = (map_names.get(target[4]+immediate)
                              if target[1] & 15 == 3 and target[3] == maps_section else target[0])
                    referenced.add(mapped)
                    map_loads[address] = mapped
                assert {'START', 'OBJECT_ZERO'} <= referenced, f'aggregate zero-prefix maps: {referenced}'
                assert 'TASK_COOKIE' not in referenced, f'aggregate identity mint: {referenced}'
                _, _, instructions = frame_of(body_of(raws, bodies, key))
                updates = [index for index, (op, reg, _, immediate) in enumerate(instructions)
                           if op == 0x85 and reg >> 4 == 0 and immediate == 2]
                assert len(updates) == 1, f'aggregate must have only its START insert: {updates}'
                for update in updates:
                    destination = None
                    for index in range(update-1, -1, -1):
                        op, reg, _, _ = instructions[index]
                        if op == 0x85:
                            break
                        if reg & 15 == 1 and (op == 0x18 or op & 7 in (1, 4, 7)):
                            destination = map_loads.get(key[1]+index*8) if op == 0x18 else None
                            break
                    assert destination == 'START', f'aggregate side/unproven insertion: {destination}'
                assert not any(op == 0x85 and reg >> 4 == 0 and immediate in (4, 112, 114)
                               for op, reg, _, immediate in instructions), 'aggregate target read'
        else:
            assert not nested, f'{name} must make no nested BPF call'
    return leaves


# Aggregate (struct/union/array) BTF returns lower by hidden out-pointer
# (sret): the machine arguments shift up one register against the BTF
# prototype, and kernels that check static-subprogram arguments against
# BTF struct types refuse the misaligned pointers (6.6 refuses p11_return
# for exactly this when a new outline returns a tuple). New outlines must
# return scalars; the four pre-existing sites below load on every
# supported kernel and stay grandfathered (name prefixes; pinned
# present so the list cannot rot silently).
GRANDFATHERED_AGGREGATE_RETURNS = (
    'scope_auth',
    'take_export_state',
    'take_selection_state',
    'classify_derive_mechanism_3C_',
)


def btf_resolve(btf, tid):
    while True:
        node = btf.types[tid]
        if node[0] not in (8, 9, 10, 11, 17, 18):
            return node
        tid = node[2]


def check_function_abis(data, report):
    elf = checker.Elf(data)
    btf = checker.Btf(elf.sections['.BTF'][1])
    functions = [node for node in btf.types[1:] if node[0] == 12]
    assert functions, 'missing emitted BTF functions'
    names = {node[1] for node in functions}
    expected = {'object_fill_return', 'object_emit_find', 'object_emit_get_attributes'}
    assert expected <= names, f'missing actual return wrappers: {expected - names}'
    over = []
    agg = []
    for node in functions:
        proto = btf.types[node[2]]
        assert proto[0] == 13, f'{node[1]} missing emitted FUNC_PROTO'
        if proto[3] > 5:
            over.append((node[1], proto[3]))
        if proto[2]:
            ret = btf_resolve(btf, proto[2])
            if ret[0] in (3, 4, 5) and not node[1].startswith(GRANDFATHERED_AGGREGATE_RETURNS):
                agg.append((node[1], ret[0], ret[2]))
        if node[1] in expected:
            report.append(f'BPF ABI {node[1]}: {proto[3]} arguments')
    assert not over, f'emitted BPF functions exceed five-register ABI: {over}'
    assert not agg, f'emitted BPF functions return aggregates by out-pointer: {agg}'
    for prefix in GRANDFATHERED_AGGREGATE_RETURNS:
        assert any(name.startswith(prefix) for name in names), \
            f'grandfathered aggregate return {prefix} vanished; drop it from the list'
    report.append(f'BPF ABI: all {len(functions)} emitted functions <=5 arguments')
    report.append('BPF ABI: no new aggregate (out-pointer) returns beyond the grandfathered four')


def check_roots(data, report):
    elf, raws, offsets, bodies, relocations = bodies_and_relocations(data)
    roots = sorted(key for key, symbol in bodies.items()
                   if symbol[0] in ('p11_return', 'sched_process_exec', 'sched_process_exit')
                   or symbol[0] == 'p11_entry' or symbol[0].startswith('p11_entry_'))
    assert roots, 'missing entry/return/exec/exit roots'
    assert any(bodies[key][0] == 'p11_return' for key in roots), 'missing p11_return root'
    for key in roots:
        total, path = longest_chain(raws, bodies, relocations, offsets, key)
        body = body_of(raws, bodies, key)
        depth = frame_of(body)[0]
        assert total <= ROOT_CHAIN_BOUND, \
            f"{bodies[key][0]} call chain {total} exceeds {ROOT_CHAIN_BOUND}: {' > '.join(path)}"
        report.append(f"root {bodies[key][0]}: frame={depth} insns={len(body) // 8} "
                      f'chain={total} path={" > ".join(path)}')
    return roots


def fault_calls_to(data, root_name):
    elf, raws, offsets, bodies, relocations = bodies_and_relocations(data)
    fault = only(bodies, 'p11_object_fault')
    root = only(bodies, root_name)
    # Outlined return branches remain part of the root's fault obligation.
    # Walk the actual reachable graph; never substitute a symbol-presence check.
    pending = [root]
    visited = set()
    calls = []
    while pending:
        caller = pending.pop()
        if caller in visited:
            continue
        visited.add(caller)
        for call in pseudo_calls(raws, offsets, bodies, relocations, caller):
            if call[1] == fault:
                calls.append(call)
            else:
                pending.append(call[1])
    return calls


def check_frames(data, report, diagnostic=False, wide=False, marker=False):
    check_maps(report, diagnostic, wide, marker)
    leaves = check_leaves(data, report)
    check_roots(data, report)

    def mutate_frame(named, over):
        key, _, deepest = leaves[named]
        assert deepest, f'no measurable addressing in {named}'
        bad = bytearray(data)
        kind, index = deepest
        at = file_offset(offsets_for(data), key, index, 2 if kind == 'off' else 4)
        struct.pack_into('<h' if kind == 'off' else '<i', bad, at, -over)
        return bad

    def offsets_for(raw):
        _, _, offsets, _, _ = bodies_and_relocations(raw)
        return offsets

    for named in ('p11_owner_start_begin', 'p11_owner_start_aggregate', 'p11_object_fault'):
        bad = mutate_frame(named, LEAF_FRAME_BOUND + 1)
        try:
            check_leaves(bytes(bad), [])
        except AssertionError:
            pass
        else:
            raise AssertionError(f'over-budget {named} frame accepted')
    elf, raws, offsets, bodies, _ = bodies_and_relocations(data)
    fault = only(bodies, 'p11_object_fault')
    body = body_of(raws, bodies, fault)
    call_at = next(index for index in range(len(body) // 8)
                   if struct.unpack_from('<BBhi', body, index * 8)[0] == 0x85)
    bad = bytearray(data)
    bad[file_offset(offsets, fault, call_at, 1)] = 0x10
    try:
        check_leaves(bytes(bad), [])
    except AssertionError:
        pass
    else:
        raise AssertionError('nested fault call accepted')
    entry = only(bodies, 'p11_return')
    depth = frame_of(body_of(raws, bodies, entry))[0]
    assert depth, 'no measurable addressing in p11_return'
    _, deepest, _ = frame_of(body_of(raws, bodies, entry))
    kind, index = deepest
    bad = bytearray(data)
    struct.pack_into('<h' if kind == 'off' else '<i', bad,
                     file_offset(offsets, entry, index, 2 if kind == 'off' else 4),
                     -(ROOT_CHAIN_BOUND + 1))
    try:
        check_roots(bytes(bad), [])
    except AssertionError:
        pass
    else:
        raise AssertionError('over-budget return chain accepted')
    report.append('frames, chains and three mutations refuse as required')


def check_journal_frames(data, report, p0=False):
    # Journal-object frame bound (v0.8.0 keymeta Task 2, spec section 8.5):
    # the same unmodified 512-byte call-chain limit covers the base
    # pair plus the length pair (FULL) or the base pair alone (P0,
    # which omits the length programs). Map shapes ride the
    # contracts/flavor checks, not this mode.
    elf, raws, offsets, bodies, relocations = bodies_and_relocations(data)
    base = ['p11_entry_journal', 'p11_return_journal']
    length = ['p11_entry_journal_length', 'p11_return_journal_length']
    for name in base:
        only(bodies, name)
    if p0:
        for name in length:
            matches = [key for key, symbol in bodies.items() if symbol[0] == name]
            assert not matches, f'P0 journal must omit {name}'
        roots = base
    else:
        for name in length:
            only(bodies, name)
        roots = base + length
    for name in roots:
        key = only(bodies, name)
        total, path = longest_chain(raws, bodies, relocations, offsets, key)
        depth = frame_of(body_of(raws, bodies, key))[0]
        assert total <= ROOT_CHAIN_BOUND, \
            f'{name} chain {total} exceeds {ROOT_CHAIN_BOUND}: {" -> ".join(path)}'
        report.append(f'journal root {name}: chain={total} own-frame={depth}')
    report.append('journal frames, chains and pair presence refuse as required')


def check_return_fault(data, report):
    calls = fault_calls_to(data, 'p11_return')
    assert calls, 'p11_return must call the fault leaf on terminal-drain failure'
    report.append(f'root p11_return: {len(calls)} reachable fault call site(s)')
    _, _, _, bodies, _ = bodies_and_relocations(data)
    for suffix in ('ordinary_return', 'object_return'):
        names = [symbol[0] for symbol in bodies.values() if suffix in symbol[0]]
        assert len(names) == 1, f'expected exactly one outlined {suffix}: {names}'
        branch_calls = fault_calls_to(data, names[0])
        assert branch_calls, f'{suffix} must propagate its checked-retire failure to fault'
        report.append(f'branch {suffix}: {len(branch_calls)} reachable fault call site(s)')


def follow_cleanup_result(data, root_name, result):
    """Follow the root from its owner cleanup call with that call returning
    `result`: the fault and gap calls made, and the call reached after them."""
    elf, raws, offsets, bodies, relocations = bodies_and_relocations(data)
    root = only(bodies, root_name)
    body = body_of(raws, bodies, root)
    insns = [struct.unpack_from('<BBhi', body, at) for at in range(0, len(body), 8)]
    called = {index: bodies[target][0]
              for index, target, _ in pseudo_calls(raws, offsets, bodies, relocations, root)}
    starts = [index for index, name in called.items() if name == 'p11_owner_cleanup']
    assert len(starts) == 1, f'{root_name} must settle owner custody once: {starts}'
    known = {0: result}
    reached = []
    taken = {0x15: lambda a, b: a == b, 0x55: lambda a, b: a != b, 0x25: lambda a, b: a > b,
             0x35: lambda a, b: a >= b, 0xa5: lambda a, b: a < b, 0xb5: lambda a, b: a <= b}
    pc = starts[0] + 1
    for _ in range(64):
        op, reg, offset, immediate = insns[pc]
        dst, src = reg & 15, reg >> 4
        if op == 0x85:
            name = called.get(pc, f'helper {immediate}')
            if name not in ('p11_object_fault', 'p11_instance_scope_gap'):
                return reached, pc
            reached.append(name)
            known = {r: v for r, v in known.items() if r > 5}
        elif op == 0x95:
            raise AssertionError(f'{root_name} returns early after cleanup result {result}')
        elif op == 0x05:
            pc += offset
        elif op & 7 in (5, 6):
            jump = taken.get(op if op & 7 == 5 else op - 1)
            assert jump and dst in known, f'unreadable branch after cleanup at {pc}'
            if jump(known[dst], immediate):
                pc += offset
        elif op == 0xb7:
            known[dst] = immediate
        elif op in (0xbf, 0xbc) and src in known:
            known[dst] = known[src]
        elif not (op in (0x67, 0x77) and immediate == 32):
            known.pop(dst, None)
        pc += 1
    raise AssertionError(f'{root_name}: no call reached after cleanup')


def check_cleanup_results(data, report, marker):
    # Cleanup returns 1 on failure, 2 when it abandoned a live call. Only 1
    # faults; a thread that exits with an abandoned call lost it, so its
    # process is marked (the new image of an exec starts fresh). Every
    # result then goes on with the same lifecycle work.
    gap = ['p11_instance_scope_gap'] if marker else []
    for root, abandoned in (('sched_process_exec', []), ('sched_process_exit', gap)):
        paths = [follow_cleanup_result(data, root, result) for result in (0, 1, 2)]
        calls = [reached for reached, _ in paths]
        assert calls == [[], ['p11_object_fault'], abandoned], f'{root}: {calls}'
        assert len({after for _, after in paths}) == 1, f'{root}: results diverge: {paths}'
        report.append(f'root {root}: cleanup results 0/1/2 make {calls}')


def check_exec_exit_fault(data, report, marker):
    check_cleanup_results(data, report, marker)
    for root in ('sched_process_exec', 'sched_process_exit'):
        calls = fault_calls_to(data, root)
        assert len(calls) == 1, f'{root} must make one sequential fault call, saw {len(calls)}'
        report.append(f'root {root}: one sequential fault call')
    cleanup = fault_calls_to(data, 'p11_owner_cleanup')
    assert not cleanup, 'cleanup must not nest the fault call'
    report.append('cleanup nests no fault call')


def scrub_flow(instructions, map_loads, callback=False):
    graph = {}
    pc = 0
    while pc < len(instructions):
        op, _, offset, immediate = instructions[pc]
        size = 2 if op == 0x18 else 1
        if size == 2:
            assert pc + 1 < len(instructions) and instructions[pc + 1][0] == 0
        if op == 0x95:
            targets = []
        elif op == 0x05:
            targets = [pc + 1 + offset]
        elif op == 0x06:
            targets = [pc + 1 + immediate]
        elif op & 7 in (5, 6) and op != 0x85:
            targets = [pc + 1, pc + 1 + offset]
        else:
            targets = [pc + size]
        graph[pc] = targets
        pc += size
    assert all(target in graph for targets in graph.values() for target in targets)
    initial = [None] * 10 + [('stack', 0)]
    if callback:
        initial[2] = ('context', 0)
    states = {0: tuple(initial)}
    pending = [0]
    while pending:
        pc = pending.pop()
        before = states[pc]
        values = list(before)
        op, reg, offset, immediate = instructions[pc]
        dst, src = reg & 15, reg >> 4
        if op == 0x85:
            values[:6] = [None] * 6
        elif op & 7 == 3 and op & 0xe0 == 0xc0:
            # Atomic fetch writes its source (CMPXCHG writes r0); the
            # non-fetch add has no implicit register result.
            if immediate & 0xf0 == 0xf0:
                values[0] = None
            elif immediate & 1:
                values[src] = None
        elif op & 7 in (0, 1, 4, 7):
            value = None
            if op == 0x18:
                value = map_loads.get(pc)
                if value is None:
                    value = ((immediate & 0xffffffff)
                             | ((instructions[pc + 1][3] & 0xffffffff) << 32))
            elif op in (0xb4, 0xb7) and offset == 0:
                value = immediate & ((1 << (32 if op == 0xb4 else 64)) - 1)
            elif op == 0xbf and offset == 0:
                value = before[src]
            elif op == 0xbc and offset == 0 and isinstance(before[src], int):
                value = before[src] & 0xffffffff
            elif op == 0x07 and offset == 0:
                if isinstance(before[dst], int):
                    value = (before[dst] + immediate) & ((1 << 64) - 1)
                elif before[dst] and before[dst][0] in ('stack', 'context'):
                    value = (before[dst][0], before[dst][1] + immediate)
            values[dst] = value
        after = tuple(values)
        for target in graph[pc]:
            previous = states.get(target)
            merged = (after if previous is None else
                      tuple(left if left == right else None
                            for left, right in zip(previous, after)))
            if previous != merged:
                states[target] = merged
                pending.append(target)
    predecessors = {pc: [] for pc in graph}
    for pc, targets in graph.items():
        for target in targets:
            predecessors[target].append(pc)
    return states, predecessors


def complete_side_scrubs(data, name='p11_owner_cleanup'):
    elf, raws, offsets, bodies, relocations = bodies_and_relocations(data)
    callback = name != 'p11_owner_cleanup'
    key = only(bodies, name)
    body = body_of(raws, bodies, key)
    instructions = [struct.unpack_from('<BBhi', body, at)
                    for at in range(0, len(body), 8)]
    # Name actual relocated map arguments, including native section-symbol
    # relocations. A nearby string/symbol is not a map-argument proof.
    maps = {(symbol[3], symbol[4]): symbol[0] for symbol in elf.symbols
            if symbol[1] & 15 == 1
            and symbol[3] in {elf.indices.get('.maps'), elf.indices.get('maps')}}
    map_loads = {}
    for pc, (op, _, _, immediate) in enumerate(instructions):
        relocation = relocations.get((key[0], key[1] + pc * 8))
        if relocation and relocation[0] == 1:
            target = relocation[1]
            name = maps.get((target[3], target[4] + immediate))
            assert op == 0x18 and name, 'scrub map relocation must name an exact map'
            map_loads[pc] = ('map', name)
    states, predecessors = scrub_flow(instructions, map_loads, callback)
    old_loops = [pc for pc, (op, _, offset, immediate) in enumerate(instructions)
                 if op & 7 in (5, 6) and offset < 0 and immediate == 432]
    assert not old_loops, f'side scrub retains 54-word backedge(s): {old_loops}'
    deletes = [pc for pc, (op, reg, _, immediate) in enumerate(instructions)
               if op == 0x85 and reg >> 4 == 0 and immediate == 3]
    assert deletes, 'cleanup must perform actual deletions'
    side_deletes, stores = [], set()
    for deleted in deletes:
        assert states[deleted][1] and states[deleted][1][0] == 'map', \
            'cleanup deletion has an unproven map argument'
        if states[deleted][1] != ('map', 'OBJECT_START'):
            continue
        side_deletes.append(deleted)
        delete_key = states[deleted][2]
        assert (delete_key == ('context', 16) if callback
                else delete_key and delete_key[0] == 'stack'), \
            'side deletion needs its actual stack or callback-context key'
        pending = [(pc, None, 424, (), frozenset({deleted}))
                   for pc in predecessors[deleted]]
        proved = 0
        while pending:
            pc, pointer, wanted, stack_writes, ancestors = pending.pop()
            assert pc not in ancestors, 'side scrub path must be loop-free'
            ancestors = ancestors | {pc}
            op, reg, offset, immediate = instructions[pc]
            dst, src = reg & 15, reg >> 4
            if op == 0x85:
                assert (reg >> 4 == 0 and immediate == 1
                        and states[pc][1] == ('map', 'OBJECT_START')), \
                    'scrub must reach the exact side lookup without an intervening call'
                assert wanted == -8 and pointer == (0, 0), \
                    'side deletion requires all 54 ordered zero stores to its lookup result'
                assert states[pc][2] == delete_key, 'scrub and deletion must use the same key'
                assert not any(origin == delete_key[0] and at < delete_key[1] + 16
                               and delete_key[1] < at + width
                               for origin, at, width in stack_writes), 'side key changed after lookup'
                proved += 1
                continue
            if op & 7 in (2, 3):
                base = states[pc][dst]
                width = {0: 4, 8: 2, 16: 1, 24: 8}[op & 0x18]
                if base and base[0] in ('stack', 'context'):
                    stack_writes += ((base[0], base[1] + offset, width),)
                else:
                    assert op in (0x7a, 0x7b), 'side scrub requires full-width ordinary stores'
                    if pointer is None:
                        pointer = (dst, 0)
                    assert pointer[0] == dst and pointer[1] + offset == wanted, \
                        'side scrub has a missing, reordered, extra or foreign word'
                    zero = (immediate == 0 if op == 0x7a else states[pc][src] == 0)
                    assert zero, 'every side scrub store must be proven zero'
                    stores.add(pc)
                    wanted -= 8
            elif pointer is not None and op & 7 in (0, 1, 4, 7) and dst == pointer[0]:
                if op == 0xbf and offset == 0:
                    pointer = (src, pointer[1])
                elif op == 0x07 and offset == 0:
                    pointer = (dst, pointer[1] + immediate)
                else:
                    raise AssertionError('side scrub pointer was clobbered or truncated')
            assert predecessors[pc], 'side scrub must originate at an actual side lookup'
            pending.extend((previous, pointer, wanted, stack_writes, ancestors)
                           for previous in predecessors[pc])
        assert proved, 'side deletion has no proven scrub path'
    assert side_deletes and len(stores) >= 54, 'missing real complete side scrub'
    return key, offsets, instructions, stores, side_deletes


def check_scrub_body(data, report, name):
    key, offsets, instructions, stores, deletes = complete_side_scrubs(data, name)
    ordered = sorted(stores)
    first = ordered[0]
    op, reg, offset, immediate = instructions[first]
    assert op == 0x7b, 'actual volatile scrub must have a source-register store'
    mutations = {
        'missing word': (0xb7, 5, 0, 0),
        'nonzero word': (0x7a, reg & 15, offset, 1),
        'unknown zero source': (op, 0xa0 | (reg & 15), offset, immediate),
        'wrong word': (op, reg, offset + 8, immediate),
        'outside side': (op, reg, 432, immediate),
        'foreign destination': (op, (reg & 0xf0) | 10, offset, immediate),
        'early delete': (0x85, 0, 0, 3),
    }
    for label, replacement in mutations.items():
        bad = bytearray(data)
        struct.pack_into('<BBhi', bad, file_offset(offsets, key, first, 0), *replacement)
        assert bytes(bad) != data, f'{label} must change actual instructions'
        try:
            complete_side_scrubs(bytes(bad), name)
        except AssertionError:
            pass
        else:
            raise AssertionError(f'{label} scrub mutation accepted')
    bad = bytearray(data)
    second = ordered[1]
    left, right = (file_offset(offsets, key, pc, 0) for pc in (first, second))
    bad[left:left + 8], bad[right:right + 8] = bad[right:right + 8], bad[left:left + 8]
    try:
        complete_side_scrubs(bytes(bad), name)
    except AssertionError:
        pass
    else:
        raise AssertionError('reordered scrub mutation accepted')
    report.append(f'{name}: {len(deletes)} actual side deletion(s), {len(stores)} '
                  'complete ordered zero stores; eight actual mutations refused')


def check_scrubs(data, report, wide=False):
    # Both capacities sweep through bpf_loop; the bound is the slot count
    # (2112 wide, 512 default). Pin the actual helper-bound callback
    # references, not nearby symbols.
    bound = 2112 if wide else 512
    _, raws, _, bodies, relocations = bodies_and_relocations(data)
    root = only(bodies, 'p11_owner_cleanup')
    body = body_of(raws, bodies, root)
    instructions = [struct.unpack_from('<BBhi', body, at)
                    for at in range(0, len(body), 8)]
    calls = [pc for pc, insn in enumerate(instructions)
             if insn == (0x85, 0, 0, 181)]
    names = ['owner_cleanup_start_callback', 'owner_cleanup_orphan_callback']
    assert len(calls) == 2, 'cleanup needs both real bounded helper calls'
    for pc, name in zip(calls, names):
        assert instructions[pc - 4] == (0xb7, 1, 0, bound), \
            'cleanup helper must cover every slot'
        assert instructions[pc - 1] == (0xb7, 4, 0, 0), 'loop flags must be zero'
        op, reg, offset, immediate = instructions[pc - 3]
        assert (op, reg, offset) == (0x18, 2, 0), 'helper callback must be argument two'
        relocation = relocations.get((root[0], root[1] + (pc - 3) * 8))
        assert relocation and relocation[0] == 1, 'callback needs its actual relocation'
        target = relocation[1]
        assert (target[3], target[4] + immediate) == only(bodies, name), \
            'cleanup helper must call the corresponding cleanup callback'
    for name in names:
        check_scrub_body(data, report, name)


def main():
    data = Path(sys.argv[1]).read_bytes()
    mode = sys.argv[2]
    report = []
    if mode in ('frames', 'frames-diagnostic', 'frames-wide', 'frames-wide-marker',
                'frames-wide-diagnostic'):
        check_frames(data, report, diagnostic='diagnostic' in mode, wide='wide' in mode,
                     marker=mode == 'frames-wide-marker')
    elif mode == 'function-abis':
        check_function_abis(data, report)
    elif mode in ('scalar-globals', 'scalar-globals-p0'):
        elf = checker.Elf(data)
        checker.validate_object_capture_globals(elf)
        checker.validate_object_capture_reachability(elf, full=mode == 'scalar-globals')
        report.append('scalar capture globals: exact u64 ABI, private reads and root reachability checked')
    elif mode == 'return-fault':
        check_return_fault(data, report)
    elif mode in ('exec-exit-fault', 'exec-exit-fault-marker'):
        check_exec_exit_fault(data, report, marker=mode.endswith('marker'))
    elif mode in ('scrubs', 'scrubs-wide'):
        check_scrubs(data, report, wide=mode == 'scrubs-wide')
    elif mode in ('journal-frames', 'journal-frames-p0'):
        check_journal_frames(data, report, p0=(mode == 'journal-frames-p0'))
    else:
        raise AssertionError(f'unknown checker mode {mode}')
    print('\n'.join(report))


main()
"##;
