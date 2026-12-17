@ the review's ordering case: r0 = r1 at a point where both are candidate registers (a reg-file fault in both at the nop) and only r1 reaches the output: r0's own relation has no output-sensitive bit, r1's (r1 = r0, proved on its own) counts in full; the two whole-register relations are one check, which therefore is in both sets
@ stage1: --fault 0x08000002 --noalias --model regs --regs r0,r1
@ domain: {"objects": {}, "registers": {}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0, "outputs": {"registers": ["r1"]}}
@ stage3: --fault-models reg-file --fault-regs r0,r1
@ invariant: 0x08000002 r0 -0x80000000 0x7fffffff 0x0 0xffffffff 0x0=0x0 | r0 = r1
@ invariant: 0x08000002 r1 -0x80000000 0x7fffffff 0x0 0xffffffff 0x0=0x0 | r1 = r0
@ json: [(p['family'], p['what'], p['lines']) for p in d['probes'] if p['kind'] == 'relation'] == [('both', 'r0 = r1', ['cmp r0, r1'])]
@ campaign: [(c['summary']['by_family']['projected']['tpr'], c['summary']['by_family']['projected']['tp'] > 0) for c in d['campaigns']] == [(1.0, True)]

mov    r0, r1
nop
bx     lr
