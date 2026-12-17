@ two candidate registers at one point (a reg-file fault in r0 and r1 at the nop) with r0 = r1, and different output-sensitive bits: only r0's low byte and r1's second byte reach the output. Each direction is proved on its own (r0 = r1 for r0, r1 = r0 for r1) and gives its own output-sensitive relation, on 0xff and on 0xff00: different checks, both kept; the two whole-register relations are the same check, built once
@ stage1: --fault 0x08000002 --noalias --model regs --regs r0,r1
@ domain: {"objects": {"out": {"size": 2, "align": 2}}, "registers": {"r3": "out"}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0, "outputs": {"objects": ["out"]}}
@ stage3: --fault-models reg-file --fault-regs r0,r1
@ invariant: 0x08000002 r0 -0x80000000 0x7fffffff 0x0 0xffffffff 0x0=0x0 | r0 = r1
@ invariant: 0x08000002 r1 -0x80000000 0x7fffffff 0x0 0xffffffff 0x0=0x0 | r1 = r0
@ invariant: 0x08000006 r2 0 16777215 0x0 0xffffff 0x0=0x0
@ json: [(p['family'], p['what']) for p in d['probes'] if p['kind'] == 'relation'] == [('original', 'r0 = r1'), ('projected', 'r0 = r1 on (r0 << 24)'), ('projected', 'r1 = r0 on ((r1 >> 8) << 24)')]
@ json: [(r, hex(m)) for r, m in d['points'][0]['output_bits'].items() if r in ('r0', 'r1')] == [('r0', '0xff'), ('r1', '0xff00')]

mov    r0, r1
nop
strb   r0, [r3]
lsrs   r2, r1, #8
strb   r2, [r3, #1]
bx     lr
