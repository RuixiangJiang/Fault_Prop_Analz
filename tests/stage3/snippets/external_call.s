@ after an external call r0 is unknown: r3 = r0 + 1 has no range, but the relation to r0 holds whatever the callee returns
@ stage1: --fault 0x08000002 --noalias
@ domain: {"objects": {"buf": {"size": 8, "align": 4, "elements": {"type": "uint32", "range": [0, 9]}}}, "registers": {"r0": "buf"}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 16, "outputs": {"registers": ["r3"]}, "preserve": {"objects": ["buf"]}}
@ invariant: 0x08000002 r1 0 9 0x0 0x9 0x0=0x0
@ invariant: 0x08000004 r2 1 10 0x1 0xa 0x0=0x0 | r2 = r1 + 1
@ invariant: 0x0800000a r3 -0x80000000 0x7fffffff 0x0 0xffffffff 0x0=0x0 | r3 = r0 + 1
@ json: [(p['lines'][0].split(',')[1:], p['lines'][1].split(',')[1], p['check']) for p in d['probes'] if p['what'] == 'r3 = r0 + 1'] == [([' r3', ' r0'], ' #1', 'bne')]

push   {r4, lr}
ldr    r1, [r0]
adds   r2, r1, #1
bl     0x08001000
adds   r3, r0, #1
pop    {r4, pc}
