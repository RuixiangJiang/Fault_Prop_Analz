@ an external call may change the GE flags: before the call uadd8 sets them to 0 (r4 = 0), after it sel picks each byte of r5 = 1 or r6 = 2 by the callee's GE, so cmp sees 1 or 2 (both unconfirmed); without the havoc it would only see 2
@ stage1: --fault 0x0800000a --noalias
@ domain: {"objects": {}, "registers": {"r4": 0, "r5": 1, "r6": 2}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 16, "outputs": {"registers": ["r2"]}}
@ benign: 0x0800000e nZCv,Nzcv
@ unconfirmed: 0x0800000e nZCv,Nzcv

push   {r4, lr}
uadd8  r3, r4, r4
bl     0x08000800
sel    r2, r5, r6
cmp    r2, #2
pop    {r4, pc}
