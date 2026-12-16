@ each fault model has its own slice: a write-back fault on r1 leaves the flags of adds right, so nothing after the site is affected; a skip also leaves the flags stale, so bne and both movs depend on it (movs r2, #0 never runs without a fault)
@ stage1: --fault 0x08000002 --noalias
@ domain: {"objects": {"buf": {"size": 8, "align": 4, "elements": {"type": "uint32", "range": [0, 9]}}}, "registers": {"r0": "buf"}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0, "outputs": {"objects": ["buf"]}}
@ stage3: --fault-models reg-writeback,skip
@ invariant: 0x08000002 r1 1 10 0x1 0xa 0x0=0x0
@ invariant: 0x0800000a r2 2 2 0x2 0x2 0x0=0x0
@ json: [(p['key'], [f.split()[-1] for f in p['faults']]) for p in d['points']] == [(0x08000002, ['reg-writeback', 'skip']), (0x08000006, ['skip']), (0x0800000a, ['skip'])]
@ expect: 0x8000006 (movs r2, #0): never executes from this entry

ldr    r1, [r0]
adds   r1, r1, #1
bne.n  nz
movs   r2, #0
b.n    done
nz:
movs   r2, #2
done:
str    r2, [r0, #4]
bx     lr
