@ Stage 3's --entry is the function the slices start from: the second routine (at 0x08000004, no label, so Stage 1's own entry is only the first instruction) cannot be reached from 0x08000000, so with Stage 2's entries the site would be unreachable and have no point; entered at --entry it has the site and the load's slice
@ stage1: --fault 0x08000006 --noalias
@ domain: {"objects": {"buf": {"size": 8, "align": 4, "elements": {"type": "uint32", "range": [0, 9]}}}, "registers": {"r0": "buf"}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0, "outputs": {"objects": ["buf"]}}
@ stage3: --entry 0x08000004 --inputs 20 --fault-models reg-writeback
@ invariant: 0x08000006 r1 1 10 0x1 0xa 0x0=0x0
@ json: [p['key'] for p in d['points']] == [0x08000006] and d['entry'] == 0x08000004
@ campaign: [(c['summary']['faulty'], c['summary']['tp'], c['summary']['fp']) for c in d['campaigns']] == [(340, 314, 0)]

movs   r0, #1
bx     lr
ldr    r1, [r0]
adds   r1, r1, #1
str    r1, [r0, #4]
bx     lr
