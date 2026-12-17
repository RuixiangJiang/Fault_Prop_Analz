@ the orrs reads the callee's r1 but sets bit 31 whatever r1 is: r2 is negative, one probe (cmp r2, #-1, bgt to the handler); the orrs's own flags are NzCv (N and C from the rotated immediate, V from the cmp; --all-bits: nothing reads them, so by default they get no passive probe)
@ stage1: --fault 0x08000008 --noalias
@ stage3: --all-bits
@ domain: {"objects": {}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 16, "outputs": {"registers": ["r2"]}}
@ invariant: 0x08000008 r2 -0x80000000 -1 0x80000000 0xffffffff 0x0=0x0
@ json: [(p['what'], p['check']) for p in d['probes'] if p['kind'] != 'flags'] == [('r2 <= -1', 'bgt')]
@ json: [p['benign_text'] for p in d['probes'] if p['kind'] == 'flags'][0] == ['NzCv']

push   {r4, lr}
bl     0x08000800
cmp    r4, #0
orrs.w r2, r1, #0x80000000
pop    {r4, pc}
