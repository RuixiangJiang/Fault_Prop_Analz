@ the orrs reads the callee's r1, but sets N whatever r1 is: its value is confirmed with a quantifier over the unknown (exact); cmp r4 does not depend on the call
@ stage1: --fault 0x08000008 --noalias
@ domain: {"objects": {}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 16, "outputs": {"registers": ["r2"]}}
@ benign: 0x08000006 nzCv,nZCv,NzCv
@ benign: 0x08000008 NzCv
@ json: all(m['exact'] for m in d['monitors'])

push   {r4, lr}
bl     0x08000800
cmp    r4, #0
orrs.w r2, r1, #0x80000000
pop    {r4, pc}
