@ an external call may change the GE flags: sel picks each byte of r5 = 1 or r6 = 2 by the callee's GE, so r2 is 1 or 2 (bit 1 != bit 0 follows from the range); without the havoc it would only be 2
@ stage1: --fault 0x0800000a --noalias
@ domain: {"objects": {}, "registers": {"r4": 0, "r5": 1, "r6": 2}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 16, "outputs": {"registers": ["r2"]}}
@ invariant: 0x0800000a r2 1 2 0x1 0x2 0x0=0x0

push   {r4, lr}
uadd8  r3, r4, r4
bl     0x08000800
sel    r2, r5, r6
cmp    r2, #2
pop    {r4, pc}
