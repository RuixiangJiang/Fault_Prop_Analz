@ after an external call r0 is unknown: r3 = r0 + 1 has no range, but the relation to r0 holds whatever the callee returns. The call gets the faulted r1, so Stage 1 lets the callee corrupt the saved lr: pop {r4, pc} may go anywhere, and the push is in the slice too; its sp (stack base + 16 - 8, the base 8-aligned inside the memory with 80 bytes above it) is a candidate (--all-bits: r0 is not an output, so by default the relation, which also checks r0, is not probed)
@ stage1: --fault 0x08000002 --noalias
@ stage3: --all-bits
@ domain: {"objects": {"buf": {"size": 8, "align": 4, "elements": {"type": "uint32", "range": [0, 9]}}}, "registers": {"r0": "buf"}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 16, "outputs": {"registers": ["r3"]}, "preserve": {"objects": ["buf"]}}
@ invariant: 0x08000002 r1 0 9 0x0 0x9 0x0=0x0
@ invariant: 0x08000004 r2 1 10 0x1 0xa 0x0=0x0 | r2 = r1 + 1
@ invariant: 0x0800000a r3 -0x80000000 0x7fffffff 0x0 0xffffffff 0x0=0x0 | r3 = r0 + 1
@ json: [(p['lines'][0].split(',')[1:], p['lines'][1].split(',')[1], p['check']) for p in d['probes'] if p['what'] == 'r3 = r0 + 1'] == [([' r3', ' r0'], ' #1', 'bne')]
@ invariant: 0x08000000 sp 0x20000008 0x2000ffb8 0x20000008 0x2000ffb8 0x7=0x0

push   {r4, lr}
ldr    r1, [r0]
adds   r2, r1, #1
bl     0x08001000
adds   r3, r0, #1
pop    {r4, pc}
