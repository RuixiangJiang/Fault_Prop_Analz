@ an IT-block point without a probe: after the block r0 is the input r0 or buf[0], any value, with no relation, and ldr sets no flag, so no probe follows the block; the concrete runs record only points that have a probe (the campaign used to stop with a KeyError at the block's end)
@ stage1: --fault 0x08000004 --noalias
@ domain: {"objects": {"buf": {"size": 4, "align": 4, "elements": {"type": "uint32", "range": [0, 4294967295]}}}, "registers": {"r1": "buf"}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0, "outputs": {"registers": ["r0"]}}
@ stage3: --inputs 20 --fault-models reg-writeback
@ invariant: 0x08000004 r0 -2147483648 2147483647 0x0 0xffffffff 0x0=0x0
@ json: [(p['key'], p['it']) for p in d['points']] == [(0x08000004, 0x08000002)] and d['probes'] == []
@ campaign: [(c['summary']['attempted'], c['summary']['faulty'], c['summary']['tp']) for c in d['campaigns']] == [(680, 680, 0)]

cmp    r2, #0
it     ne
ldrne  r0, [r1]
bx     lr
